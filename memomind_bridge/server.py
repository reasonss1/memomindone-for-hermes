import asyncio
import hmac
import logging
import secrets
import socket
from contextlib import AsyncExitStack, asynccontextmanager, nullcontext, suppress
from dataclasses import dataclass, field
from time import monotonic
from uuid import uuid4

from aiohttp import WSMsgType, web

from . import chat_proxy, wire
from .pairing import Pairing
from .state import GrantStore, StateError

LOOPBACK = "127.0.0.1"
API = "/local/v1"
PROXY_PATH = "/memomind/ws"
ADMIN_PATHS = {f"{API}/pair/{suffix}" for suffix in ("start", "access", "pending", "status", "approve", "revoke")}
MAX_SOCKETS = 8
MAX_PENDING_HANDSHAKES = 2  # Per listener, separate from the authenticated node.
PROXY_HANDSHAKE_BURST = 24
PROXY_HANDSHAKES_PER_SECOND = 2


def valid_local_secret(value):
    """Format and an obvious repetition check, not an entropy guarantee."""
    return (wire.matches(wire.TOKEN, value) and len(set(value)) >= 12
            and not any(all(char == value[i % period] for i, char in enumerate(value))
                        for period in range(1, len(value) // 2 + 1)))


@dataclass(frozen=True)
class Settings:
    admin_token: str = field(repr=False)
    read_token: str = field(repr=False)
    invite_ttl_s: float = 300
    connect_timeout_s: float = 10
    invoke_timeout_ms: int = 5000

    def __post_init__(self):
        if any(not valid_local_secret(value)
               for value in (self.admin_token, self.read_token)):
            raise ValueError("Invalid local secret format or obvious repetition; generate with token_urlsafe(32).")
        if hmac.compare_digest(self.admin_token, self.read_token):
            raise ValueError("Admin and read tokens must differ.")
        if not (0 < self.invite_ttl_s <= 600 and 0 < self.connect_timeout_s <= 30):
            raise ValueError("Invalid pairing deadlines.")
        if type(self.invoke_timeout_ms) is not int or not 1 <= self.invoke_timeout_ms <= 15000:
            raise ValueError("Invalid invocation deadline.")


class LocalError(Exception):
    def __init__(self, status: int, code: str):
        self.status, self.code = status, code
        super().__init__(code)


class ListenerStartError(OSError):
    """Socket startup failed; the listener context unwound successfully."""


def reply(body: dict, *, status: int = 200) -> web.Response:
    return web.json_response(body, status=status, headers={"Cache-Control": "no-store"})


def loopback_port(request: web.Request, *, proxy_only=False) -> int:
    transport = request.transport
    peer = transport.get_extra_info("peername") if transport else None
    local = transport.get_extra_info("sockname") if transport else None
    if not peer or not local or peer[0] != LOOPBACK or local[0] != LOOPBACK:
        raise LocalError(403, "LOCAL_TRANSPORT_REQUIRED")
    hosts = request.headers.getall("Host", ())
    if len(hosts) != 1 or hosts[0] != f"{LOOPBACK}:{local[1]}" or "Origin" in request.headers:
        raise LocalError(403, "LOCAL_TRANSPORT_REQUIRED")
    # A routing assertion, not proof of TLS or identity. The edge enforces actual TLS.
    if proxy_only:
        if request.headers.getall("X-Forwarded-Proto", []) != ["https"]:
            raise LocalError(403, "WSS_PROXY_REQUIRED")
    elif any(
        name.lower() in {"forwarded", "x-real-ip"} or name.lower().startswith("x-forwarded-")
        for name in request.headers
    ):
        raise LocalError(403, "LOCAL_TRANSPORT_REQUIRED")
    return local[1]


def require_bearer(request: web.Request, expected: str) -> None:
    values = request.headers.getall("Authorization", ())
    if (len(values) != 1 or not values[0].startswith("Bearer ")
            or not wire.matches(wire.TOKEN, values[0][7:])
            or not hmac.compare_digest(values[0][7:], expected)):
        raise LocalError(401, "UNAUTHORIZED")


def require_empty(request: web.Request) -> None:
    if request.can_read_body:
        raise LocalError(400, "UNEXPECTED_BODY")


async def require_object(request: web.Request, fields: set[str]):
    if request.content_type != "application/json" or "Content-Encoding" in request.headers:
        raise LocalError(415, "JSON_REQUIRED")
    try:
        data = wire.parse_json((await request.read()).decode("utf-8"))
    except web.HTTPRequestEntityTooLarge:
        raise LocalError(413, "BODY_TOO_LARGE") from None
    except (ValueError, RecursionError):
        raise LocalError(400, "INVALID_PARAMS") from None
    if (not isinstance(data, dict) or set(data) != fields
            or ("deviceId" in fields and not wire.matches(wire.FINGERPRINT, data["deviceId"]))):
        raise LocalError(400, "INVALID_PARAMS")
    return data


@asynccontextmanager
async def listen(app: web.Application, port: int):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((LOOPBACK, port))
        except OSError as exc:
            raise ListenerStartError(exc.errno, exc.strerror) from None
        bound = listener.getsockname()[1]
        quiet = logging.Logger("memomind.http", level=logging.CRITICAL + 1)
        runner = web.AppRunner(app, access_log=None, logger=quiet, handler_cancellation=True, auto_decompress=False,
                               shutdown_timeout=2)
        try:
            await runner.setup()
            try:
                await web.SockSite(runner, listener).start()
            except OSError as exc:
                # If cleanup fails it replaces this error; do not classify a cleanup error as retryable.
                raise ListenerStartError(exc.errno, exc.strerror) from None
            yield bound
        finally:
            await runner.cleanup()


@dataclass
class Invocation:
    id: str
    expires: float
    result: asyncio.Future


@dataclass(eq=False)
class Node:
    socket: web.WebSocketResponse
    device_id: str
    declares_control: bool
    ready: bool = False
    invocation: Invocation | None = None


class Bridge:
    def __init__(self, settings: Settings, store: GrantStore | None = None, *, accepting=True, chat=None):
        self.settings = settings
        self.accepting = accepting
        self.active_requests = 0
        self.store = store
        self.chat = chat
        self.pairing = Pairing(settings.invite_ttl_s, store.initial_grant if store else None,
                               store.save if store else None)
        self.started = monotonic()
        self.pending_handshakes = {False: 0, True: 0}  # local, proxy-only
        self.proxy_tokens = float(PROXY_HANDSHAKE_BURST)
        self.proxy_refilled_at = self.started
        self.sockets: set[web.WebSocketResponse] = set()
        self.node: Node | None = None

    def require_state(self):
        if self.store and not self.store.available:
            raise StateError()

    async def pair_body(self, request, fields):
        body = await require_object(request, fields)
        self.require_state()  # A write may have failed while awaiting the request body.
        return body

    async def pair_start(self, request):
        require_empty(request)
        if self.pairing.grant:
            raise LocalError(409, "ALREADY_PAIRED")
        token = secrets.token_urlsafe(32)
        port = loopback_port(request)
        code = wire.encode64(wire.compact({"url": f"ws://{LOOPBACK}:{port}/", "bootstrapToken": token}).encode("ascii"))
        self.pairing.start(token, uses_access=False)
        return reply({"setupCode": code, "expiresInMs": int(self.settings.invite_ttl_s * 1000)}, status=201)

    async def pair_access(self, request):
        token = (await self.pair_body(request, {"accessToken"}))["accessToken"]
        if not valid_local_secret(token) or any(hmac.compare_digest(token, key) for key in (
            self.settings.admin_token, self.settings.read_token,
        )) or (self.chat is not None and self.chat.uses_upstream_key(token)):
            raise LocalError(400, "INVALID_ACCESS_TOKEN")
        if self.pairing.grant:
            raise LocalError(409, "ALREADY_PAIRED")
        self.pairing.start(token, uses_access=True)
        return reply({"expiresInMs": int(self.settings.invite_ttl_s * 1000)}, status=201)

    async def pair_pending(self, request):
        require_empty(request)
        pending = self.pairing.pending()
        return reply({"pending": pending.public() if pending else None})

    async def pair_status(self, request):
        require_empty(request)
        node, grant = self.node, self.pairing.grant
        online = bool(node and node.ready and not node.socket.closed)
        return reply({"deviceId": grant.device_id if grant else None, "connected": online,
                      "commands": [wire.COMMAND] if online and node and node.declares_control else []})

    async def pair_approve(self, request):
        body = await self.pair_body(request, {"deviceId", "requestId"})
        pending = self.pairing.pending()
        if not pending or (pending.device_id, pending.request_id) != (body["deviceId"], body["requestId"]):
            raise LocalError(404, "PAIR_REQUEST_NOT_FOUND")
        if pending.approved:
            raise LocalError(409, "ALREADY_APPROVED")
        pending.approved = True
        return reply({"approved": True})

    async def pair_revoke(self, request):
        device_id = (await self.pair_body(request, {"deviceId"}))["deviceId"]
        grant, pending = self.pairing.grant, self.pairing.pending()
        if grant and grant.device_id == device_id:
            try:
                self.pairing.commit(None)
            finally:
                if self.chat is not None:
                    self.chat.cancel()
                if self.node:
                    node = self.node
                    self.detach(node)
                    await self.close_socket(node.socket, 1008)
        elif pending and pending.device_id == device_id:
            self.pairing.invite = None
        else:
            raise LocalError(404, "PAIR_DEVICE_NOT_FOUND")
        return reply({"revoked": True})

    async def volume(self, request):
        require_empty(request)
        node = self.node
        if not node or not node.ready or node.socket.closed:
            raise LocalError(503, "NODE_OFFLINE")
        if not node.declares_control:
            raise LocalError(403, "COMMAND_NOT_AVAILABLE")
        if node.invocation:
            raise LocalError(409, "NODE_BUSY")
        timeout_ms = self.settings.invoke_timeout_ms
        invocation = Invocation(str(uuid4()), monotonic() + timeout_ms / 1000,
                                asyncio.get_running_loop().create_future())
        node.invocation = invocation
        try:
            async with asyncio.timeout(timeout_ms / 1000):
                await self.send(node.socket, wire.invoke_event(invocation.id, node.device_id, timeout_ms))
                status, body = await invocation.result
            self.require_state()
            if not node.ready:
                raise LocalError(503, "NODE_OFFLINE")
            return reply(body, status=status)
        except TimeoutError:
            raise LocalError(504, "DEVICE_TIMEOUT") from None
        except ConnectionError:
            raise LocalError(503, "NODE_OFFLINE") from None
        finally:
            node.invocation = None
            invocation.result.cancel()

    @staticmethod
    async def send(socket, frame):
        async with asyncio.timeout(1):
            await socket.send_str(wire.compact(frame))

    @staticmethod
    async def close_socket(socket, code=1001, message=b""):
        if socket.prepared and not socket.closed:
            with suppress(ConnectionError, TimeoutError):
                await socket.close(code=code, message=message, drain=False)

    def detach(self, node):
        if self.node is node:
            self.node = None
        node.ready = False
        if node.invocation and not node.invocation.result.done():
            node.invocation.result.set_result((503, {"error": "NODE_OFFLINE"}))

    async def shutdown(self, _app):
        if self.chat is not None:
            self.chat.cancel()
        if self.node:
            self.detach(self.node)
        await asyncio.gather(*(self.close_socket(ws) for ws in self.sockets))

    def charge_proxy_upgrade(self):
        # The peer is the loopback proxy; never let forwarded identities partition this budget.
        now = monotonic()
        self.proxy_tokens = min(PROXY_HANDSHAKE_BURST, self.proxy_tokens +
                                (now - self.proxy_refilled_at) * PROXY_HANDSHAKES_PER_SECOND)
        self.proxy_refilled_at = now
        if self.proxy_tokens < 1:
            raise LocalError(429, "HANDSHAKE_RATE_LIMIT")
        self.proxy_tokens -= 1

    async def websocket(self, request, *, proxy_only=False):
        require_empty(request)
        if len(self.sockets) >= MAX_SOCKETS:
            raise LocalError(503, "SOCKET_LIMIT")
        if self.pending_handshakes[proxy_only] >= MAX_PENDING_HANDSHAKES:
            raise LocalError(503, "HANDSHAKE_LIMIT")
        ws = web.WebSocketResponse(timeout=0.5, heartbeat=30, compress=False, max_msg_size=wire.MAX_FRAME)
        if not ws.can_prepare(request).ok:
            raise LocalError(400, "WEBSOCKET_REQUIRED")
        if proxy_only:
            self.charge_proxy_upgrade()
        self.sockets.add(ws)
        self.pending_handshakes[proxy_only] += 1
        node = None
        close_code = 1008
        close_message = b""
        try:
            await ws.prepare(request)
            nonce, conn_id = str(uuid4()), str(uuid4())
            await self.send(ws, wire.event("connect.challenge", {"nonce": nonce, "ts": wire.now_ms()}))
            msg = await ws.receive(timeout=self.settings.connect_timeout_s)
            if msg.type is not WSMsgType.TEXT:
                return ws
            request_id, method, params = wire.request_frame(msg.data)
            try:
                self.require_state()  # A challenge from before a failed revoke cannot admit a device.
                if method != "connect":
                    raise wire.WireError("first request must be connect")
                proof = wire.connect_proof(params, nonce, allow_node_v3=proxy_only)
                token, issued_at = self.pairing.admit(proof, allow_bootstrap=not proxy_only)
                if self.node and not self.node.socket.closed:
                    raise wire.WireError("node already connected", detail="NODE_ALREADY_CONNECTED")
            except wire.WireError as exc:
                if exc.error["code"] == "NOT_PAIRED":
                    request_id_hint = exc.error["details"]["requestId"]
                    close_message = f"pairing required (requestId: {request_id_hint})".encode("ascii")
                await self.send(ws, wire.response(request_id, error=exc.error))
                return ws
            except StateError:
                error = wire.WireError("device state unavailable", code="UNAVAILABLE", detail="STATE_UNAVAILABLE")
                await self.send(ws, wire.response(request_id, error=error.error))
                return ws
            node = Node(ws, proof.device_id, proof.declares_control)
            self.pending_handshakes[proxy_only] -= 1
            self.node = node
            await self.send(ws, wire.response(request_id, payload=wire.hello(
                conn_id, token, issued_at, int((monotonic() - self.started) * 1000), protocol=proof.protocol,
            )))
            del token, proof, params, msg  # No reason to retain admission material in the receive loop.
            node.ready = self.node is node and not ws.closed
            await self._node_requests(node)
            close_code = 1001
        except (ConnectionError, TimeoutError, wire.WireError):
            pass  # Never include an incoming frame, HTTP parser error, or credential in logs.
        finally:
            if node:
                self.detach(node)
            try:
                await self.close_socket(ws, close_code, close_message)
            finally:
                self.sockets.discard(ws)
                if node is None:
                    self.pending_handshakes[proxy_only] -= 1
        return ws

    async def _node_requests(self, node):
        ws = node.socket
        tick_s = wire.TICK_MS / 1000
        next_tick = monotonic() + tick_s
        while node.ready:
            if monotonic() >= next_tick:
                await self.send(ws, wire.event("tick", {"ts": wire.now_ms()}))
                next_tick = monotonic() + tick_s
            try:
                msg = await ws.receive(timeout=max(0.001, next_tick - monotonic()))
            except TimeoutError:
                continue
            if not node.ready or msg.type is not WSMsgType.TEXT:
                return
            request_id, method, params = wire.request_frame(msg.data)
            try:
                if method != "node.invoke.result":
                    raise wire.WireError("method unavailable to node", detail="METHOD_NOT_ALLOWED")
                payload = self.invocation_result(node, params)
            except wire.WireError as err:
                await self.send(ws, wire.response(request_id, error=err.error))
            else:
                await self.send(ws, wire.response(request_id, payload=payload))

    @staticmethod
    def invocation_result(node, params):
        wire.validate_result(params, node.device_id)
        pending = node.invocation
        if (not pending or pending.id != params["id"] or pending.result.done()
                or monotonic() >= pending.expires):
            return {"ok": True, "ignored": True}
        if not params["ok"]:
            result = (502, {"error": "DEVICE_ERROR"})
        else:
            try:
                result = (200, {"volume": wire.volume_value(params)})
            except (ValueError, RecursionError):
                result = (502, {"error": "INVALID_RESULT"})
        pending.result.set_result(result)
        return {"ok": True}


def make_app(settings: Settings) -> web.Application:
    return bridge_app(Bridge(settings))


def bridge_app(bridge: Bridge, *, proxy_only=False, chat_only=False) -> web.Application:
    settings = bridge.settings
    proxy_path = chat_proxy.CHAT_PATH if chat_only else PROXY_PATH if proxy_only else None

    @web.middleware
    async def boundary(request, handler):
        try:
            loopback_port(request, proxy_only=proxy_path is not None)
            if request.query_string:
                raise LocalError(400, "UNEXPECTED_QUERY")
            if proxy_path is not None and request.raw_path != proxy_path:
                raise LocalError(404, "NOT_FOUND")
            if proxy_path is None and request.path in ADMIN_PATHS:
                require_bearer(request, settings.admin_token)
            elif proxy_path is None and request.path == f"{API}/volume":
                require_bearer(request, settings.read_token)
            bridge.require_state()
            if not bridge.accepting:
                raise LocalError(503, "BRIDGE_NOT_READY")
            bridge.active_requests += 1
            try:
                return await handler(request)
            finally:
                bridge.active_requests -= 1
        except LocalError as exc:
            if chat_only:
                code = "HTTPS_PROXY_REQUIRED" if exc.code == "WSS_PROXY_REQUIRED" else exc.code
                return chat_proxy.error(exc.status, code)
            return reply({"error": exc.code}, status=exc.status)
        except StateError:
            if chat_only:
                return chat_proxy.error(503, "STATE_UNAVAILABLE")
            return reply({"error": "STATE_UNAVAILABLE"}, status=503)

    app = web.Application(middlewares=[boundary], client_max_size=chat_proxy.MAX_BODY_BYTES if chat_only else 2048)
    app.on_shutdown.append(bridge.shutdown)
    if chat_only:
        async def proxy_chat(request):
            return await bridge.chat.handle(request, bridge)

        app.router.add_post(chat_proxy.CHAT_PATH, proxy_chat)
        return app
    if proxy_only:
        async def proxy_ws(request):
            return await bridge.websocket(request, proxy_only=True)

        app.router.add_get(PROXY_PATH, proxy_ws, allow_head=False)
        return app
    app.router.add_get("/", bridge.websocket, allow_head=False)
    app.router.add_post(f"{API}/pair/start", bridge.pair_start)
    app.router.add_post(f"{API}/pair/access", bridge.pair_access)
    app.router.add_get(f"{API}/pair/pending", bridge.pair_pending, allow_head=False)
    app.router.add_get(f"{API}/pair/status", bridge.pair_status, allow_head=False)
    app.router.add_post(f"{API}/pair/approve", bridge.pair_approve)
    app.router.add_post(f"{API}/pair/revoke", bridge.pair_revoke)
    app.router.add_post(f"{API}/volume", bridge.volume)
    return app


@asynccontextmanager
async def run_bridge(settings: Settings, port: int, *, state_dir=None, proxy_port=None,
                     proxy_chat_port=None, chat_base_url=None, chat_api_key=None):
    ports = [value for value in (port, proxy_port, proxy_chat_port) if value not in (None, 0)]
    if (proxy_port is not None or proxy_chat_port is not None) and (
        state_dir is None or len(ports) != len(set(ports))
    ):
        raise ValueError("Proxy requires persistent state and a separate backend port.")
    chat = None
    if proxy_chat_port is not None:
        if not isinstance(chat_base_url, str) or not chat_base_url or not isinstance(chat_api_key, str) or not chat_api_key:
            raise ValueError("Chat requires a local Hermes API address and a dedicated key.")
        chat = chat_proxy.ChatProxy(chat_base_url, chat_api_key)
        if any(chat.uses_upstream_key(token) for token in (settings.admin_token, settings.read_token)):
            raise ValueError("The Hermes API key must differ from both local bridge credentials.")
    startup_error = None
    if state_dir is not None:
        state_dir.parent.mkdir(parents=True, exist_ok=True)
    with (GrantStore.open(state_dir) if state_dir is not None else nullcontext()) as store:
        bridge = Bridge(settings, store, accepting=False, chat=chat)
        async with AsyncExitStack() as stack:
            try:
                local = await stack.enter_async_context(listen(bridge_app(bridge), port))
                proxy = None
                if proxy_port is not None:
                    proxy = await stack.enter_async_context(listen(bridge_app(bridge, proxy_only=True), proxy_port))
                result = local, proxy
                if proxy_chat_port is not None:
                    chat_port = await stack.enter_async_context(listen(bridge_app(bridge, chat_only=True), proxy_chat_port))
                    result = local, proxy, chat_port
            except ListenerStartError as exc:
                # No request handler was enabled. Report the error only after successful cleanup under the lock.
                startup_error = exc
            else:
                bridge.accepting = True
                try:
                    yield result
                finally:
                    bridge.accepting = False
        task = asyncio.current_task()
        if bridge.active_requests or (task is not None and task.cancelling()):
            # Do not trust a cleanup that returned with work or cancellation still outstanding.
            raise StateError()
    if startup_error is not None:
        raise startup_error
