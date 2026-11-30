"""Explicit loopback clients; neither proxies nor redirects are allowed."""

import aiohttp

from . import wire
from .server import API, LOOPBACK

LOCAL_ERRORS = frozenset({
    "UNAUTHORIZED", "UNEXPECTED_BODY", "LOCAL_TRANSPORT_REQUIRED", "ALREADY_PAIRED", "ALREADY_APPROVED",
    "INVALID_PARAMS", "PAIR_REQUEST_NOT_FOUND", "PAIR_DEVICE_NOT_FOUND", "NODE_OFFLINE", "NODE_BUSY",
    "COMMAND_NOT_AVAILABLE", "DEVICE_TIMEOUT", "INVALID_RESULT", "DEVICE_ERROR",
    "INVALID_ACCESS_TOKEN", "STATE_UNAVAILABLE", "BRIDGE_NOT_READY",
})
MAX_CHAT_CHARS = 4096


class ClientError(Exception):
    pass


async def _read_json(response, limit):
    if response.content_type != "application/json":
        raise ValueError("not JSON")
    chunks = bytearray()
    async for chunk in response.content.iter_chunked(4096):
        chunks.extend(chunk)
        if len(chunks) > limit:
            raise ValueError("response too large")
    return wire.parse_json(chunks.decode("utf-8"))


async def _call(port, method, path, token, data, timeout, *, hermes=False):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ClientError("INVALID_PORT")
    headers = {"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"}
    try:
        async with aiohttp.ClientSession(trust_env=False, auto_decompress=False,
                                         timeout=aiohttp.ClientTimeout(total=timeout)) as session:
            async with session.request(method, f"http://{LOOPBACK}:{port}{path}", headers=headers,
                                       json=data, allow_redirects=False) as res:
                if res.status not in (200, 201):
                    if hermes:
                        raise ClientError("HERMES_HTTP_ERROR")
                    error = (await _read_json(res, 4096)).get("error") if res.content_type == "application/json" else None
                    raise ClientError(error if isinstance(error, str) and error in LOCAL_ERRORS else "BRIDGE_HTTP_ERROR")
                return await _read_json(res, 64 * 1024 if hermes else 4096)
    except (aiohttp.ClientError, TimeoutError):
        raise ClientError("HERMES_UNAVAILABLE" if hermes else "BRIDGE_UNAVAILABLE") from None
    except (ValueError, AttributeError, RecursionError):
        raise ClientError("HERMES_INVALID_RESPONSE" if hermes else "BRIDGE_INVALID_RESPONSE") from None


async def local_call(port, action, token, data=None):
    method, suffix = {
        "pair-start": ("POST", "pair/start"), "pair-access": ("POST", "pair/access"),
        "pending": ("GET", "pair/pending"), "status": ("GET", "pair/status"),
        "approve": ("POST", "pair/approve"), "revoke": ("POST", "pair/revoke"),
        "volume": ("POST", "volume"),
    }[action]
    if not wire.matches(wire.TOKEN, token):
        raise ClientError("LOCAL_SECRETS_REQUIRED")
    response = await _call(port, method, f"{API}/{suffix}", token, data, 17)
    if not isinstance(response, dict):
        raise ClientError("BRIDGE_INVALID_RESPONSE")
    if action == "volume":
        n = response.get("volume")
        if set(response) != {"volume"} or type(n) is not int or not 0 <= n <= 100:
            raise ClientError("BRIDGE_INVALID_RESPONSE")
    return response


async def chat(port, token, message, model="hermes-agent"):
    if not wire.matches(wire.TOKEN, token):
        raise ClientError("HERMES_KEY_REQUIRED")
    if not message.strip() or len(message) > MAX_CHAT_CHARS:
        raise ClientError("INVALID_CHAT_TEXT")
    if not wire.matches(wire.ID, model):
        raise ClientError("INVALID_MODEL_NAME")
    data = {"model": model, "messages": [{"role": "user", "content": message}], "stream": False}
    result = await _call(port, "POST", "/v1/chat/completions", token, data, 30, hermes=True)
    try:
        choice = result["choices"][0]
        text = choice["message"]["content"]
        if choice["finish_reason"] != "stop" or not isinstance(text, str) or not text.strip():
            raise ValueError
    except (KeyError, IndexError, TypeError, ValueError):
        raise ClientError("HERMES_INVALID_RESPONSE") from None
    return "".join(c for c in text if c.isprintable() or c in "\n\t")


def mcp_stdio(port, token):
    if not wire.matches(wire.TOKEN, token):
        raise ClientError("LOCAL_SECRETS_REQUIRED")
    try:
        from mcp.server.fastmcp import FastMCP
        from mcp.types import ToolAnnotations
    except ImportError:
        raise ClientError("MCP_DEPENDENCY_REQUIRED") from None

    mcp = FastMCP("MemoMind read-only", log_level="ERROR")

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    async def query_volume() -> dict[str, int | str]:
        """Read the volume reported by the one locally approved MemoMind node."""
        try:
            return await local_call(port, "volume", token)
        except ClientError as exc:
            return {"error": str(exc)}

    mcp.run(transport="stdio")
