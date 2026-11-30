import argparse
import asyncio
import getpass
import os
import secrets
import signal
import sys
import warnings
from pathlib import Path

from . import clients, credentials, wire
from .server import LOOPBACK, Settings, run_bridge
from .state import StateError

DEFAULT_PORT = 18790
STATE_DIR = credentials.state_dir()


def options(argv):
    parser = argparse.ArgumentParser(description="MemoMindOne for Hermes device and chat bridge (loopback only)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="bridge port (default: 18790)")
    cmds = parser.add_subparsers(dest="action", required=True)
    init = cmds.add_parser("init", help="create private local bridge credentials")
    init.add_argument("--chat", action="store_true", help="also generate an independent Hermes HTTP credential")
    setup = cmds.add_parser("init-hermes", help="prepare an isolated local Hermes profile for text chat")
    setup.add_argument("--port", type=int, default=8643, dest="hermes_port", help="local Hermes API port")
    serve = cmds.add_parser("serve", help="run the bridge in the foreground")
    serve.add_argument("--invoke-timeout-ms", type=int, default=5000)
    serve.add_argument("--persist", action="store_true", help="persist approved device verifiers")
    serve.add_argument("--state-dir", type=Path, default=STATE_DIR, help="private bridge state directory")
    serve.add_argument("--proxy-ws-port", type=int, help="enable a separate loopback-only WSS proxy backend")
    serve.add_argument("--proxy-chat-port", type=int, help="enable a separate loopback-only SSE proxy backend")
    serve.add_argument("--hermes-port", type=int, default=8643, help="port of the isolated local Hermes API")
    cmds.add_parser("pair-start", help="show a short-lived enrollment code only on the controlling TTY")
    cmds.add_parser("pair-access", help="register a new App Access Token through hidden terminal input")
    cmds.add_parser("new-access", help="generate an App Access Token and show it only on the private TTY")
    cmds.add_parser("pending", help="inspect the exact pending identity for manual review")
    cmds.add_parser("status", help="inspect the approved node and its current connection")
    approve = cmds.add_parser("approve", help="approve the exact request and verified fingerprint")
    approve.add_argument("request_id")
    approve.add_argument("device_id")
    revoke = cmds.add_parser("revoke", help="revoke the exact device fingerprint")
    revoke.add_argument("device_id")
    cmds.add_parser("volume", help="query volume through the local bridge")
    cmds.add_parser("mcp", help="read-only MCP server over stdio (optional dependency)")
    chat = cmds.add_parser("chat", help="send terminal stdin text to a separately configured local Hermes API")
    chat.add_argument("--hermes-port", type=int, default=8642)
    chat.add_argument("--model", default="hermes-agent")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be 1–65535")
    if args.action == "init-hermes" and not 1 <= args.hermes_port <= 65535:
        parser.error("Hermes API port must be 1–65535")
    if args.action == "serve" and args.proxy_ws_port is not None and (
        not args.persist or not 1 <= args.proxy_ws_port <= 65535 or args.proxy_ws_port == args.port
    ):
        parser.error("--proxy-ws-port needs --persist and a different port in 1–65535")
    if args.action == "serve" and args.proxy_chat_port is not None:
        ports = (args.port, args.proxy_ws_port, args.proxy_chat_port, args.hermes_port)
        if not args.persist or None in ports or len(set(ports)) != len(ports) or any(not 1 <= port <= 65535 for port in ports):
            parser.error("--proxy-chat-port needs a persistent WSS listener and a distinct valid Hermes port")
    return args


async def serve(args, settings):
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    assert task is not None
    stop_signal = abort_signal = None

    def stop(signum):
        nonlocal stop_signal, abort_signal
        if stop_signal is None:
            stop_signal = signum
            stopped.set()
        else:
            abort_signal = signum
            task.cancel()

    signals = (signal.SIGINT, signal.SIGTERM)
    try:
        for signum in signals:
            loop.add_signal_handler(signum, stop, signum)
        chat = {}
        if args.proxy_chat_port is not None:
            chat_key = credentials.get_token("hermes")
            if not wire.matches(wire.TOKEN, chat_key) or chat_key in (settings.admin_token, settings.read_token):
                raise clients.ClientError("INDEPENDENT_HERMES_KEY_REQUIRED")
            chat = {"proxy_chat_port": args.proxy_chat_port,
                    "chat_base_url": f"http://{LOOPBACK}:{args.hermes_port}", "chat_api_key": chat_key}
        async with run_bridge(settings, args.port, state_dir=args.state_dir if args.persist else None,
                              proxy_port=args.proxy_ws_port, **chat) as ports:
            local, proxy = ports[:2]
            print(f"MemoMind bridge listening on {LOOPBACK}:{local}", flush=True)
            if proxy is not None:
                print(f"WSS proxy backend on {LOOPBACK}:{proxy} (same-host proxy only)", flush=True)
            if len(ports) == 3:
                print(f"SSE proxy backend on {LOOPBACK}:{ports[2]} (same-host proxy only)", flush=True)
            await stopped.wait()
    except asyncio.CancelledError:
        if abort_signal is None:
            raise
    finally:
        for signum in signals:
            loop.remove_signal_handler(signum)
    if abort_signal is not None:
        return 128 + abort_signal
    return 130 if stop_signal == signal.SIGINT else 0


async def register_access(port, token, access):
    result = await clients.local_call(port, "pair-access", token, {"accessToken": access})
    expiry = result.get("expiresInMs")
    if type(expiry) is not int or not 0 <= expiry <= 600_000 or set(result) != {"expiresInMs"}:
        raise clients.ClientError("BRIDGE_INVALID_RESPONSE")
    return expiry


async def local_command(args, token):
    if args.action == "new-access":
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise clients.ClientError("INTERACTIVE_TTY_REQUIRED")
        with open("/dev/tty", "w", encoding="utf-8") as tty:
            access = secrets.token_urlsafe(32)
            await register_access(args.port, token, access)
            tty.write(f"MemoMind Access Token (private):\n{access}\n")
        return
    if args.action == "pair-access":
        if not sys.stdin.isatty():
            raise clients.ClientError("INTERACTIVE_TTY_REQUIRED")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                access = getpass.getpass("New App Access Token (hidden): ")
        except (EOFError, OSError, getpass.GetPassWarning):
            raise clients.ClientError("INTERACTIVE_TTY_REQUIRED") from None
        expiry = await register_access(args.port, token, access)
        print(wire.compact({"expiresInMs": expiry}))
        return
    if args.action == "pair-start":
        if not sys.stdout.isatty():
            raise clients.ClientError("INTERACTIVE_TTY_REQUIRED")
        try:
            tty = open("/dev/tty", "w", encoding="utf-8")
        except OSError:
            raise clients.ClientError("INTERACTIVE_TTY_REQUIRED") from None
        with tty:
            result = await clients.local_call(args.port, args.action, token)
            code = result.get("setupCode")
            if not isinstance(code, str) or not wire.BASE64URL.fullmatch(code) or len(code) > 512:
                raise clients.ClientError("BRIDGE_INVALID_RESPONSE")
            tty.write("One-time enrollment code (keep private):\n" + code + "\n")
        return
    data = None
    if args.action in {"approve", "revoke"}:
        if not wire.matches(wire.FINGERPRINT, args.device_id):
            raise clients.ClientError("INVALID_DEVICE_FINGERPRINT")
        data = {"deviceId": args.device_id}
        if args.action == "approve":
            if not wire.matches(wire.ID, args.request_id):
                raise clients.ClientError("INVALID_REQUEST_ID")
            data["requestId"] = args.request_id
    print(wire.compact(await clients.local_call(args.port, args.action, token, data)))


def main(argv=None):
    args = options(argv)
    try:
        if args.action in {"volume", "mcp", "chat"} and "MEMOMIND_ADMIN_TOKEN" in os.environ:
            raise clients.ClientError("ADMIN_SECRET_IN_READER_ENV")
        if args.action == "init":
            print(credentials.initialize(include_chat=args.chat))
        elif args.action == "init-hermes":
            from . import hermes_setup

            try:
                print(hermes_setup.initialize_profile(port=args.hermes_port))
            except FileExistsError as exc:
                print(exc, file=sys.stderr)
                return 1
        elif args.action == "serve":
            admin, read = credentials.get_token("admin"), credentials.get_token("read")
            if not wire.matches(wire.TOKEN, admin) or not wire.matches(wire.TOKEN, read):
                raise clients.ClientError("LOCAL_SECRETS_REQUIRED")
            return asyncio.run(serve(args, Settings(admin, read, invoke_timeout_ms=args.invoke_timeout_ms)))
        elif args.action == "mcp":
            clients.mcp_stdio(args.port, credentials.get_token("read"))
        elif args.action == "chat":
            key = os.getenv("MEMOMIND_HERMES_KEY", "")
            if not wire.matches(wire.TOKEN, key):
                raise clients.ClientError("HERMES_KEY_REQUIRED")
            message = sys.stdin.read(clients.MAX_CHAT_CHARS + 1).rstrip("\n")
            print(asyncio.run(clients.chat(args.hermes_port, key, message, args.model)))
        else:
            role = "read" if args.action == "volume" else "admin"
            asyncio.run(local_command(args, credentials.get_token(role)))
    except clients.ClientError as exc:
        print(exc, file=sys.stderr)
        return 1
    except StateError:
        print("STATE_UNAVAILABLE", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("LOCAL_STARTUP_OR_IO_ERROR", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
