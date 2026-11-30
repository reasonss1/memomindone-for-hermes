"""Verify the bridge's loopback Hermes request and assistant-only SSE contract."""

import json
import socket
import unittest

from aiohttp import web

from memomind_bridge.hermes_chat import HermesChatError, MAX_EVENT_BYTES, stream_reply


KEY = 'local-test-bearer-for-hermes'
SESSION = 'memo-test.123'


def chunk(delta, finish_reason=None):
    body = {"object": "chat.completion.chunk", "choices": [
        {"index": 0, "delta": delta, "finish_reason": finish_reason}
    ]}
    return b"data: " + json.dumps(body, ensure_ascii=False).encode() + b"\r\n\r\n"


class HermesChatTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.requests = []
        sock = socket.socket()
        self.addCleanup(sock.close)
        app = web.Application()
        app.router.add_post('/v1/chat/completions', self.handle)
        app.router.add_post('/redirect-target', self.handle_redirect)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        sock.bind(('127.0.0.1', 0))
        self.url = f'http://127.0.0.1:{sock.getsockname()[1]}'
        await web.SockSite(runner, sock).start()

    async def handle(self, request):
        self.requests.append((await request.json(), dict(request.headers)))
        if self.redirect:
            raise web.HTTPTemporaryRedirect('/redirect-target')
        response = web.StreamResponse(headers={'Content-Type': 'text/event-stream; charset=utf-8'})
        await response.prepare(request)
        for piece in self.pieces:
            await response.write(piece)
        return response

    async def handle_redirect(self, request):
        self.requests.append('redirected')
        return web.Response()

    def reply(self, **overrides):
        args = dict(text='声控测试', session_id=SESSION, base_url=self.url, api_key=KEY)
        return stream_reply(**(args | overrides))

    async def test_delivers_only_text_and_uses_the_server_selected_model(self):
        self.redirect = False
        text_chunk = chunk({'content': '你好，'})
        split = text_chunk.index('你'.encode()) + 1
        self.pieces = [
            b': keepalive\n\n',
            chunk({'role': 'assistant'}),
            b'event: hermes.tool.progress\r\n' + chunk({'content': 'private tool output'}),
            chunk({'reasoning_content': 'private reasoning'}),
            text_chunk[:split], text_chunk[split:],
            chunk({'content': '世界'}),
            chunk({}, 'stop'), b'data: [DONE]\r\n\r\n',
        ]
        reply = [piece async for piece in self.reply(base_url=self.url + '/v1/')]
        self.assertEqual(reply, ['你好，', '世界'])
        body, headers = self.requests[0]
        self.assertEqual(body, {'messages': [{'role': 'user', 'content': '声控测试'}], 'stream': True})
        self.assertEqual(headers['Authorization'], f'Bearer {KEY}')
        self.assertEqual(headers['X-Hermes-Session-Id'], SESSION)
        self.assertEqual(headers['Accept-Encoding'], 'identity')

    async def test_rejects_redirect_even_to_the_same_listener(self):
        self.redirect = True
        with self.assertRaisesRegex(HermesChatError, '^HERMES_HTTP_ERROR$'):
            _ = [piece async for piece in self.reply()]
        self.assertEqual(len(self.requests), 1)

    async def test_fails_closed_on_incomplete_or_sensitive_upstream_errors(self):
        self.redirect = False
        cases = [
            [chunk({'content': 'partial'})],
            [chunk({'content': 'partial'}), chunk({}, 'length'), b'data: [DONE]\n\n'],
            [b'data: {"error":{"message":"sensitive provider failure"}}\n\n'],
            [chunk({}, 'stop'), b'data: [DONE]\n\n'],
        ]
        for index, self.pieces in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaisesRegex(HermesChatError, '^HERMES_INCOMPLETE$'):
                    _ = [piece async for piece in self.reply()]

    async def test_bounds_unterminated_events_and_rejects_malformed_json(self):
        self.redirect = False
        self.pieces = [b'data: ' + b'x' * MAX_EVENT_BYTES]
        with self.assertRaisesRegex(HermesChatError, '^HERMES_RESPONSE_TOO_LARGE$'):
            _ = [piece async for piece in self.reply()]
        self.pieces = [b'data: {no: json}\n\n']
        with self.assertRaisesRegex(HermesChatError, '^HERMES_INVALID_RESPONSE$'):
            _ = [piece async for piece in self.reply()]
        self.pieces = [chunk({'role': 'tool', 'content': 'tool output'})]
        with self.assertRaisesRegex(HermesChatError, '^HERMES_INVALID_RESPONSE$'):
            _ = [piece async for piece in self.reply()]

    async def test_rejects_nonloopback_and_unsolicited_url_parts_before_issuing_requests(self):
        for url in ('http://localhost:8642', 'https://127.0.0.1:8642', 'http://127.0.0.1',
                    'http://127.0.0.1:99999', 'http://127.0.0.1:8642/v1?extra=1', self.url + '/api/jobs',
                    'http://127.0.0.1:8642@203.0.113.3:8642', 'http://127.0.0.1:8642\r\n'):
            with self.subTest(url=url):
                with self.assertRaisesRegex(HermesChatError, '^INVALID_HERMES_URL$'):
                    _ = [piece async for piece in self.reply(base_url=url)]
        self.assertEqual(self.requests, [])
