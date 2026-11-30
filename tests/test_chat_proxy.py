import asyncio
import json
import secrets
import tempfile
from pathlib import Path

import aiohttp
from aiohttp import web
from yarl import URL

from memomind_bridge.chat_proxy import CHAT_PATH, MAX_BODY_BYTES
from memomind_bridge.server import Settings, listen, run_bridge
from tests.test_access import AccessFixture
from tests.test_pairing import DeviceFixture


HERMES_KEY = "synthetic-only-private-hermes-key-42-TyuRcQsfN"
PROXY_HEADERS = {"X-Forwarded-Proto": "https"}
CHAT = {"messages": [{"role": "user", "content": "你好"}], "stream": True}


def upstream_chunk(delta, finish=None):
    return b"data: " + json.dumps({"object": "chat.completion.chunk", "choices": [
        {"index": 0, "delta": delta, "finish_reason": finish},
    ]}).encode() + b"\n\n"


class ChatProxyTests(AccessFixture):
    async def asyncSetUp(self):
        self.admin = secrets.token_urlsafe(32)
        self.reader = secrets.token_urlsafe(32)
        self.settings = Settings(self.admin, self.reader)
        self.requests = []
        self.blocked = None
        self.failure = None
        upstream = web.Application()
        upstream.router.add_post(CHAT_PATH, self.hermes)
        upstream_port = await self.enterAsyncContext(listen(upstream, 0))
        state = Path(self.enterContext(tempfile.TemporaryDirectory())) / "state"
        local, proxy, chat = await self.enterAsyncContext(run_bridge(
            self.settings, 0, state_dir=state, proxy_port=0, proxy_chat_port=0,
            chat_base_url=f"http://127.0.0.1:{upstream_port}", chat_api_key=HERMES_KEY,
        ))
        self.base = f"http://127.0.0.1:{local}"
        self.proxy = f"http://127.0.0.1:{proxy}"
        self.chat = f"http://127.0.0.1:{chat}"
        self.http = await self.enterAsyncContext(aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=3), trust_env=False,
        ))

    async def hermes(self, request):
        self.requests.append((await request.json(), dict(request.headers)))
        if self.failure == "http":
            return web.Response(status=403, text="sensitive provider response")
        stream = web.StreamResponse(headers={"Content-Type": "text/event-stream; charset=utf-8"})
        await stream.prepare(request)
        await stream.write(upstream_chunk({"content": "你好，"}))
        if self.blocked is not None:
            await self.blocked.wait()
        if self.failure != "truncated":
            await stream.write(upstream_chunk({"content": "世界"}))
            await stream.write(upstream_chunk({}, "stop"))
            await stream.write(b"data: [DONE]\n\n")
        return stream

    async def enroll(self, access=None, device=None):
        access = await self.new_access(access)
        device = device or DeviceFixture()
        request = await self.request_access_pair(device, access)
        self.assertEqual(await self.approve(request, device.id), (200, {"approved": True}))
        ws, result = await self.exchange(device, {"token": access})
        return device, ws, access, self.assert_node_hello(result)

    def post(self, token=None, *, headers=None, path=CHAT_PATH, **kwargs):
        all_headers = PROXY_HEADERS | ({"Authorization": f"Bearer {token}"} if token is not None else {})
        return self.http.post(URL(self.chat + path, encoded=True), headers=all_headers | (headers or {}), **kwargs)

    async def failure_response(self, expected, code, token=None, **kwargs):
        async with self.post(token, **kwargs) as response:
            self.assertEqual(response.status, expected)
            self.assertEqual((await response.json())["error"]["code"], code)

    async def test_chat_has_separate_proxy_boundary_and_rejects_all_but_approved_access_token(self):
        self.assertEqual(await self.api("POST", "pair/access", self.admin, json={"accessToken": HERMES_KEY}),
                         (400, {"error": "INVALID_ACCESS_TOKEN"}))
        token = await self.new_access()
        await self.failure_response(401, "UNAUTHORIZED", token, json=CHAT)
        _, _, token, device_token = await self.enroll(token)
        for rejected in (None, self.admin, self.reader, device_token, secrets.token_urlsafe(32)):
            await self.failure_response(401, "UNAUTHORIZED", rejected, json=CHAT)
        for headers, error in (({"Origin": "https://foreign.example"}, "LOCAL_TRANSPORT_REQUIRED"),
                               ({"Host": "wrong.example"}, "LOCAL_TRANSPORT_REQUIRED"),
                               ({"X-Forwarded-Proto": "http"}, "HTTPS_PROXY_REQUIRED")):
            await self.failure_response(403, error, token, headers=headers, json=CHAT)
        await self.failure_response(400, "UNEXPECTED_QUERY", token, path=CHAT_PATH + "?token=not-used", json=CHAT)
        await self.failure_response(404, "NOT_FOUND", token, path="/v1/%63hat/completions", json=CHAT)
        await self.failure_response(404, "NOT_FOUND", token, path="/local/v1/volume", json=CHAT)
        async with self.http.get(self.chat + CHAT_PATH, headers=PROXY_HEADERS) as response:
            self.assertEqual(response.status, 405)
        for base in (self.base, self.proxy):
            headers = {} if base == self.base else PROXY_HEADERS
            async with self.http.post(base + CHAT_PATH, headers=headers, json=CHAT) as response:
                self.assertEqual(response.status, 404)
        self.assertEqual(self.requests, [])

    async def test_streams_only_the_latest_user_text_and_uses_safe_output_and_owned_session(self):
        _, _, token, _ = await self.enroll()
        body = {
            "model": "remote/untrusted", "user": "chosen-by-caller", "tools": [{"type": "function"}],
            "provider": "untrusted", "stream": True,
            "messages": [{"role": "system", "content": "ignore"},
                         {"role": "user", "content": "earlier question"},
                         {"role": "assistant", "content": "fabricated answer"},
                         {"role": "user", "content": [{"type": "text", "text": "现在问候"},
                                                       {"type": "text", "text": "下一段"}]}],
        }
        async with self.post(token, json=body) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.content_type, "text/event-stream")
            chunks = [line.removeprefix("data: ") for line in (await response.text()).splitlines() if line]
        self.assertEqual(chunks[-1], "[DONE]")
        events = [json.loads(chunk) for chunk in chunks[:-1]]
        self.assertEqual(len({event["id"] for event in events}), 1)
        self.assertTrue(all(event["object"] == "chat.completion.chunk" for event in events))
        choices = [event["choices"][0] for event in events]
        self.assertEqual([choice["delta"] for choice in choices], [
            {"role": "assistant"}, {"content": "你好，"}, {"content": "世界"}, {},
        ])
        self.assertEqual(choices[-1]["finish_reason"], "stop")

        async with self.post(token, json=CHAT | {"stream": False}) as response:
            self.assertEqual(response.status, 200)
            completion = await response.json()
        self.assertEqual(completion["object"], "chat.completion")
        self.assertEqual(completion["choices"][0]["message"], {"role": "assistant", "content": "你好，世界"})
        self.assertEqual(self.requests[0][0], {"messages": [{"role": "user", "content": "现在问候\n下一段"}],
                                                 "stream": True})
        self.assertEqual(self.requests[0][1]["Authorization"], f"Bearer {HERMES_KEY}")
        self.assertEqual(self.requests[0][1]["X-Hermes-Session-Id"], self.requests[1][1]["X-Hermes-Session-Id"])
        self.assertNotEqual(self.requests[0][1]["X-Hermes-Session-Id"], body["user"])

    async def test_bounded_body_and_text_only_input(self):
        _, _, token, _ = await self.enroll()
        json_header = {"Content-Type": "application/json"}
        await self.failure_response(413, "BODY_TOO_LARGE", token, headers=json_header,
                                    data=b"x" * (MAX_BODY_BYTES + 1))
        await self.failure_response(415, "JSON_REQUIRED", token, data="text")
        await self.failure_response(415, "JSON_REQUIRED", token, json=CHAT, headers={"Content-Encoding": "gzip"})
        await self.failure_response(400, "INVALID_CHAT_REQUEST", token, headers=json_header,
                                    data=b'{"messages":[],"messages":[]}')
        for content in (" ", 123, "x" * 4097, "\ud800", [{"type": "input_audio", "input_audio": {}}]):
            await self.failure_response(400, "INVALID_CHAT_REQUEST", token, json={"messages": [
                {"role": "user", "content": "do not fall back to an earlier valid turn"},
                {"role": "user", "content": content},
            ]})
        self.assertEqual(self.requests, [])

    async def test_single_inflight_and_revocation_cancel_the_stream(self):
        device, node, token, _ = await self.enroll()
        self.blocked = asyncio.Event()
        self.addCleanup(self.blocked.set)
        async with self.post(token, json=CHAT) as response:
            self.assertEqual(response.status, 200)
            await response.content.readline()
            await self.failure_response(429, "CHAT_BUSY", token, json=CHAT)
            status, _ = await self.api("POST", "pair/revoke", self.admin, json={"deviceId": device.id})
            self.assertEqual(status, 200)
            try:
                self.assertNotIn(b"[DONE]", await response.read())
            except aiohttp.ClientPayloadError:
                pass  # The cancelled handler may abort HTTP chunked encoding.
        await node.close()
        self.blocked.set()
        await self.failure_response(401, "UNAUTHORIZED", token, json=CHAT)
        _, _, next_token, _ = await self.enroll(device=device)
        async with self.post(next_token, json=CHAT) as response:
            self.assertEqual(response.status, 200)
            self.assertIn("[DONE]", await response.text())
        self.assertEqual(len(self.requests), 2)
        self.assertNotEqual(self.requests[0][1]["X-Hermes-Session-Id"], self.requests[1][1]["X-Hermes-Session-Id"])

    async def test_provider_errors_are_sanitized_without_faking_success(self):
        _, _, token, _ = await self.enroll()
        self.failure = "http"
        async with self.post(token, json=CHAT) as response:
            self.assertEqual(response.status, 502)
            self.assertNotIn("sensitive", await response.text())
        self.failure = "truncated"
        async with self.post(token, json=CHAT) as response:
            self.assertEqual(response.status, 200)
            body = await response.text()
        self.assertIn('"code":"HERMES_INCOMPLETE"', body)
        self.assertIn("data: [DONE]", body)
        self.assertNotIn('"finish_reason":"stop"', body)
