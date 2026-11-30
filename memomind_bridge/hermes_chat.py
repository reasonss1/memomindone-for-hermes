"""Narrow streaming client for a local Hermes API server."""

import re

import aiohttp

from .wire import parse_json


MAX_TEXT_CHARS = 4096
MAX_REPLY_CHARS = 32 * 1024
MAX_EVENT_BYTES = 32 * 1024
MAX_STREAM_BYTES = 512 * 1024
_BASE_URL = re.compile(r"http://(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})(?:/v1)?/?")
_SESSION_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_API_KEY = re.compile(r"[!-~]{16,512}")
_TIMEOUT = aiohttp.ClientTimeout(total=90, connect=3, sock_read=20)


class HermesChatError(Exception):
    """A stable error code safe to return to a device."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _endpoint(base_url: str) -> str:
    match = _BASE_URL.fullmatch(base_url) if isinstance(base_url, str) else None
    if match is None or int(match[2]) > 65535:
        raise HermesChatError("INVALID_HERMES_URL")
    return f"http://{match[1]}:{match[2]}/v1/chat/completions"


async def _message_events(content):
    buffer = bytearray()
    data = []
    event = b""
    event_size = total = 0
    async for chunk in content.iter_chunked(4096):
        total += len(chunk)
        if total > MAX_STREAM_BYTES:
            raise HermesChatError("HERMES_RESPONSE_TOO_LARGE")
        buffer.extend(chunk)
        while (end := buffer.find(b"\n")) >= 0:
            if end > MAX_EVENT_BYTES:
                raise HermesChatError("HERMES_RESPONSE_TOO_LARGE")
            line = bytes(buffer[:end]).removesuffix(b"\r")
            del buffer[:end + 1]
            if not line:
                if data and event in (b"", b"message"):
                    yield b"\n".join(data)
                data.clear()
                event = b""
                event_size = 0
                continue
            field, _, value = line.partition(b":")
            value = value.removeprefix(b" ")
            if field == b"event":
                event = value
            elif field == b"data":
                event_size += len(value) + 1
                if event_size > MAX_EVENT_BYTES:
                    raise HermesChatError("HERMES_RESPONSE_TOO_LARGE")
                data.append(value)
        if len(buffer) > MAX_EVENT_BYTES:
            raise HermesChatError("HERMES_RESPONSE_TOO_LARGE")


def _completion(event: bytes) -> tuple[str, bool]:
    try:
        chunk = parse_json(event.decode("utf-8"))
        if not isinstance(chunk, dict):
            raise ValueError
        if "error" in chunk:
            raise HermesChatError("HERMES_INCOMPLETE")
        if chunk.get("object") != "chat.completion.chunk":
            raise ValueError
        choice, = chunk["choices"]
        if type(choice["index"]) is not int or choice["index"] != 0:
            raise ValueError
        delta = choice["delta"]
        if not isinstance(delta, dict):
            raise ValueError
        if delta.get("role") not in (None, "assistant"):
            raise ValueError
        text = delta.get("content")
        reason = choice["finish_reason"]
        if text is not None and not isinstance(text, str):
            raise ValueError
        if reason not in (None, "stop"):
            raise HermesChatError("HERMES_INCOMPLETE")
        if text:
            text.encode("utf-8")
    except (KeyError, TypeError, ValueError, RecursionError):
        raise HermesChatError("HERMES_INVALID_RESPONSE") from None
    return text or "", reason == "stop"


async def stream_reply(text: str, *, session_id: str, base_url: str, api_key: str):
    """Yield only assistant text deltas for one turn in a bridge-owned session."""
    if not isinstance(text, str) or len(text) > MAX_TEXT_CHARS or not text.strip():
        raise HermesChatError("INVALID_CHAT_TEXT")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise HermesChatError("INVALID_CHAT_TEXT") from None
    if not isinstance(session_id, str) or not _SESSION_ID.fullmatch(session_id):
        raise HermesChatError("INVALID_HERMES_SESSION")
    if not isinstance(api_key, str) or not _API_KEY.fullmatch(api_key):
        raise HermesChatError("HERMES_KEY_REQUIRED")

    endpoint = _endpoint(base_url)
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Hermes-Session-Id": session_id,
        "Accept": "text/event-stream",
        "Accept-Encoding": "identity",
    }
    request = {"messages": [{"role": "user", "content": text}], "stream": True}
    size = 0
    finished = False
    has_text = False
    try:
        async with aiohttp.ClientSession(trust_env=False, auto_decompress=False, timeout=_TIMEOUT) as session:
            async with session.post(endpoint, json=request, headers=headers, allow_redirects=False) as response:
                if response.status != 200:
                    raise HermesChatError("HERMES_HTTP_ERROR")
                if (response.content_type != "text/event-stream"
                        or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
                    raise HermesChatError("HERMES_INVALID_RESPONSE")
                async for event in _message_events(response.content):
                    if event == b"[DONE]":
                        if not finished or not has_text:
                            raise HermesChatError("HERMES_INCOMPLETE")
                        return
                    if finished:
                        raise HermesChatError("HERMES_INVALID_RESPONSE")
                    piece, finished = _completion(event)
                    if piece:
                        has_text = has_text or bool(piece.strip())
                        size += len(piece)
                        if size > MAX_REPLY_CHARS:
                            raise HermesChatError("HERMES_RESPONSE_TOO_LARGE")
                        yield piece
    except TimeoutError:
        raise HermesChatError("HERMES_TIMEOUT") from None
    except aiohttp.ClientError:
        raise HermesChatError("HERMES_UNAVAILABLE") from None
    raise HermesChatError("HERMES_INCOMPLETE")
