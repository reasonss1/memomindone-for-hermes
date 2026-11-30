import secrets
import unittest

import aiohttp

from memomind_bridge.server import Settings, listen, make_app


class LoopbackCase(unittest.IsolatedAsyncioTestCase):
    settings_overrides = {}

    async def asyncSetUp(self):
        self.admin = secrets.token_urlsafe(32)
        self.reader = secrets.token_urlsafe(32)
        self.settings = Settings(self.admin, self.reader, **self.settings_overrides)
        self.port = await self.enterAsyncContext(listen(make_app(self.settings), 0))
        self.base = f"http://127.0.0.1:{self.port}"
        self.http = await self.enterAsyncContext(aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=3), trust_env=False,
        ))

    async def api(self, method, path, token=None, *, headers=None, **kwargs):
        headers = dict(headers or {})
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        async with self.http.request(
            method, self.base + "/local/v1/" + path, headers=headers, **kwargs,
        ) as res:
            return res.status, await res.json()


class BoundaryTests(LoopbackCase):
    async def test_volume_requires_dedicated_reader_token(self):
        for token, status in ((None, 401), ("invalid", 401), (self.admin, 401), (self.reader, 503)):
            with self.subTest(status=status):
                actual, _ = await self.api("POST", "volume", token)
                self.assertEqual(actual, status)

    async def test_pair_routes_require_admin_token_not_reader(self):
        for method, path in (("GET", "pair/pending"), ("POST", "pair/start"),
                             ("POST", "pair/approve"), ("POST", "pair/revoke")):
            with self.subTest(path=path):
                actual, body = await self.api(method, path, self.reader)
                self.assertEqual(actual, 401)
                self.assertEqual(body, {"error": "UNAUTHORIZED"})
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))

    async def test_browser_proxy_and_wrong_host_are_refused_even_with_valid_bearer(self):
        for headers in ({"Origin": "https://example.test"}, {"Origin": "null"},
                        {"Host": f"localhost:{self.port}"},
                        {"Forwarded": "for=127.0.0.1"}, {"X-Forwarded-Proto": "https"},
                        {"X-Real-IP": "127.0.0.1"}):
            with self.subTest(header=next(iter(headers))):
                status, body = await self.api("GET", "pair/pending", self.admin, headers=headers)
                self.assertEqual((status, body), (403, {"error": "LOCAL_TRANSPORT_REQUIRED"}))
                with self.assertRaises(aiohttp.WSServerHandshakeError) as error:
                    async with self.http.ws_connect(self.base + "/", headers=headers):
                        self.fail("unexpected WS upgrade")
                self.assertEqual(error.exception.status, 403)

    async def test_tokens_in_query_and_generic_control_routes_not_supported(self):
        status, _ = await self.api("POST", "volume?op=VS", self.reader)
        self.assertEqual(status, 400)
        status, _ = await self.api("POST", "volume", self.reader, json={"op": "VS", "v": 100})
        self.assertEqual(status, 400)
        for path in ("invoke", "chat", "shell", "pair/auto"):
            async with self.http.post(self.base + "/local/v1/" + path) as res:
                self.assertEqual(res.status, 404)

    async def test_missing_short_or_reused_local_secret_refuses_startup(self):
        for admin, reader in (("", self.reader), (self.admin, "short"), (self.reader, self.reader)):
            with self.assertRaises(ValueError):
                Settings(admin, reader)
        self.assertTrue(all(secret not in repr(self.settings) for secret in (self.admin, self.reader)))

    async def test_obvious_weak_or_repeating_local_secret_refuses_startup(self):
        for weak in ("A" * 43, "abcdefgh23456789_AB-XYZ" * 2, ("abcdefghXY_" * 4)[:43]):
            with self.assertRaises(ValueError):
                Settings(weak, self.reader)
            with self.assertRaises(ValueError):
                Settings(self.admin, weak)
