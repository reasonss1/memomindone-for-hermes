"""MemoMind's App-facing OpenAI-compatible text chat endpoint."""

import asyncio
import hmac
from contextlib import aclosing, suppress
from time import time
from uuid import uuid4

from aiohttp import web

from . import hermes_chat, wire
from .pairing import matches_digest
from .state import StateError


CHAT_PATH = "/v1/chat/completions"
MAX_BODY_BYTES = 32 * 1024
BODY_TIMEOUT_S = 5
TURN_TIMEOUT_S = 90
MODEL = "hermes-agent"


def error_body(status, code):
    category = {401: "authentication_error", 429: "rate_limit_error"}.get(status)
    if category is None:
        category = "server_error" if status >= 500 else "invalid_request_error"
    return {"error": {"code": code, "message": code, "type": category}}


def error(status, code):
    return web.json_response(error_body(status, code), status=status, headers={"Cache-Control": "no-store"})


def chat_input(data):
    if not isinstance(data, dict) or type(data.get("stream", False)) is not bool:
        raise ValueError
    messages = data.get("messages")
    if not isinstance(messages, list):
        raise ValueError
    newest = next((item for item in reversed(messages)
                   if isinstance(item, dict) and item.get("role") == "user"), None)
    if newest is None:
        raise ValueError
    text = newest.get("content")
    if isinstance(text, list):
        parts = []
        for part in text:
            if (not isinstance(part, dict) or part.keys() != {"type", "text"}
                    or part["type"] != "text" or not isinstance(part["text"], str)):
                raise ValueError
            parts.append(part["text"])
        text = "\n".join(parts)
    if not isinstance(text, str) or not text.strip() or len(text) > hermes_chat.MAX_TEXT_CHARS:
        raise ValueError
    text.encode("utf-8")  # Reject unpaired surrogates before opening an upstream request.
    return text, data.get("stream", False)


async def event(response, body):
    await response.write(b"data: " + wire.compact(body).encode("utf-8") + b"\n\n")


class ChatProxy:
    def __init__(self, base_url, api_key):
        self.base_url = base_url
        self.api_key = api_key
        self.active = None
        self.grant = None
        self.session_id = None

    def uses_upstream_key(self, token):
        return hmac.compare_digest(token.encode("ascii"), self.api_key.encode("utf-8"))

    def cancel(self):
        self.grant = self.session_id = None
        if self.active is not None and not self.active.cancelling():
            self.active.cancel()

    @staticmethod
    def require_current(bridge, grant):
        bridge.require_state()
        if not bridge.accepting or bridge.pairing.grant is not grant:
            raise StateError()

    async def handle(self, request, bridge):
        grant = bridge.pairing.grant
        headers = request.headers.getall("Authorization", ())
        if (grant is None or len(headers) != 1 or not headers[0].startswith("Bearer ")
                or not wire.matches(wire.TOKEN, headers[0][7:])
                or self.uses_upstream_key(headers[0][7:])
                or not matches_digest(grant.access_digest, headers[0][7:])):
            return error(401, "UNAUTHORIZED")
        if request.content_type != "application/json" or "Content-Encoding" in request.headers:
            return error(415, "JSON_REQUIRED")
        if self.active is not None:
            return error(429, "CHAT_BUSY")

        self.active = asyncio.current_task()
        try:
            try:
                async with asyncio.timeout(BODY_TIMEOUT_S):
                    text, streaming = chat_input(wire.parse_json((await request.read()).decode("utf-8")))
            except web.HTTPRequestEntityTooLarge:
                return error(413, "BODY_TOO_LARGE")
            except (ValueError, RecursionError):
                return error(400, "INVALID_CHAT_REQUEST")
            except TimeoutError:
                return error(408, "CHAT_BODY_TIMEOUT")
            self.require_current(bridge, grant)
            if self.grant is not grant:
                self.grant, self.session_id = grant, f"memomind-{uuid4().hex}"
            return await self.deliver(request, bridge, grant, text, streaming)
        finally:
            self.active = None

    async def deliver(self, request, bridge, grant, text, streaming):
        metadata = {"id": f"chatcmpl-{uuid4().hex}", "created": int(time()), "model": MODEL}
        response = web.StreamResponse(headers={
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
        })
        parts = []

        async def delta(fields, finish=None):
            self.require_current(bridge, grant)
            await event(response, {**metadata, "object": "chat.completion.chunk", "choices": [
                {"index": 0, "delta": fields, "finish_reason": finish},
            ]})

        try:
            async with asyncio.timeout(TURN_TIMEOUT_S), aclosing(hermes_chat.stream_reply(
                text, session_id=self.session_id, base_url=self.base_url, api_key=self.api_key,
            )) as reply:
                async for part in reply:
                    self.require_current(bridge, grant)
                    if streaming:
                        if not response.prepared:
                            await response.prepare(request)
                            await delta({"role": "assistant"})
                        await delta({"content": part})
                    else:
                        parts.append(part)
                self.require_current(bridge, grant)
                if streaming and response.prepared:
                    await delta({}, "stop")
                    self.require_current(bridge, grant)
                    await response.write(b"data: [DONE]\n\n")
                    return response
                if not parts:
                    return error(502, "HERMES_INCOMPLETE")
                return web.json_response({**metadata, "object": "chat.completion", "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": "".join(parts)},
                     "finish_reason": "stop"},
                ]}, headers={"Cache-Control": "no-store"})
        except hermes_chat.HermesChatError as exc:
            status, code = (504 if exc.code == "HERMES_TIMEOUT" else 502), exc.code
        except TimeoutError:
            status, code = 504, "HERMES_TIMEOUT"
        except StateError:
            if response.prepared:
                response.force_close()
                return response
            return error(503, "STATE_UNAVAILABLE")
        if not response.prepared:
            return error(status, code)
        with suppress(ConnectionError, StateError, TimeoutError):
            async with asyncio.timeout(1):
                self.require_current(bridge, grant)
                await event(response, error_body(status, code))
                self.require_current(bridge, grant)
                await response.write(b"data: [DONE]\n\n")
        return response
