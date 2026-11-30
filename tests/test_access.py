import secrets

from aiohttp import WSMsgType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.test_invoke import InvokeFixture
from tests.test_pairing import DeviceFixture


class AccessFixture(InvokeFixture):
    async def new_access(self, access=None):
        access = access or secrets.token_urlsafe(32)
        status, data = await self.api("POST", "pair/access", self.admin, json={"accessToken": access})
        self.assertEqual(status, 201)
        self.assertEqual(set(data), {"expiresInMs"})
        self.assertGreater(data["expiresInMs"], 0)
        return access

    async def request_access_pair(self, device, access, **options):
        ws, response = await self.exchange(device, {"token": access}, **options)
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "NOT_PAIRED")
        detail = response["error"]["details"]
        self.assertEqual((detail["code"], detail["deviceId"]), ("PAIRING_REQUIRED", device.id))
        self.assertEqual(detail["requestedRole"], "node")
        self.assertEqual(detail["requestedScopes"], [])
        closed = await ws.receive(timeout=2)
        self.assertEqual((closed.type, closed.data), (WSMsgType.CLOSE, 1008))
        self.assertTrue((closed.extra or "").startswith("pairing required"))
        return detail["requestId"]

    def assert_node_hello(self, res, *, protocol=4):
        self.assertIs(res["ok"], True)
        hello = res["payload"]
        self.assertEqual((hello["type"], hello["protocol"]), ("hello-ok", protocol))
        self.assertEqual(set(hello["auth"]), {"deviceToken", "role", "scopes", "issuedAtMs"})
        self.assertEqual((hello["auth"]["role"], hello["auth"]["scopes"]), ("node", []))
        return hello["auth"]["deviceToken"]

    async def enroll_access(self, device=None, **options):
        device = device or DeviceFixture()
        access = await self.new_access()
        request_id = await self.request_access_pair(device, access, **options)
        self.assertEqual(await self.approve(request_id, device.id), (200, {"approved": True}))
        ws, response = await self.exchange(device, {"token": access}, **options)
        token = self.assert_node_hello(response)
        self.assertTrue(token != access)
        return device, ws, access, token


class AccessTests(AccessFixture):
    async def test_token_field_needs_a_signature_and_manual_approval_of_exact_identity(self):
        self.assertEqual(await self.api("POST", "pair/access", self.reader), (401, {"error": "UNAUTHORIZED"}))
        access, device, other = await self.new_access(), DeviceFixture(), DeviceFixture()
        for auth, options in (({}, {}), ({"token": self.admin}, {}), ({"token": self.reader}, {}),
                              ({"token": secrets.token_urlsafe(32)}, {}), ({"bootstrapToken": access}, {}),
                              ({"deviceToken": access}, {}), ({"token": access}, {"signing_key": other.key}),
                              ({"token": access}, {"role": "operator"}),
                              ({"token": access}, {"commands": ["system.run"]})):
            ws, denied = await self.exchange(device, auth, **options)
            self.assertIs(denied["ok"], False)
            self.assertNotEqual(denied["error"]["code"], "NOT_PAIRED")
            self.assertEqual((await ws.receive(timeout=2)).type, WSMsgType.CLOSE)
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))
        request_id = await self.request_access_pair(device, access, commands=("memomind.control", "system.run"))
        self.assertEqual(await self.request_access_pair(device, access), request_id)
        self.assertEqual((await self.approve(request_id, device.id, self.reader))[0], 401)
        self.assertEqual((await self.approve(request_id, other.id))[0], 404)
        _, denied = await self.exchange(other, {"token": access})
        self.assertIs(denied["ok"], False)
        self.assertEqual(await self.approve(request_id, device.id), (200, {"approved": True}))
        self.assertEqual(await self.api("POST", "volume", self.reader), (503, {"error": "NODE_OFFLINE"}))
        ws, response = await self.exchange(device, {"token": access})
        self.assert_node_hello(response)
        call, invoke = await self.begin(ws)
        await self.result(ws, invoke, payloadJSON='{"v":27}')
        self.assertEqual(await call, (200, {"volume": 27}))

    async def test_reconnect_token_selection_matches_pinned_signature_precedence(self):
        device, ws, access, device_token = await self.enroll_access(signature_version=2)
        await ws.close()
        for auth in ({"token": access}, {"deviceToken": device_token},
                     {"token": device_token}, {"token": device_token, "deviceToken": device_token},
                     {"deviceToken": device_token, "token": access}):  # deliberately deviceToken first in JSON
            ws, response = await self.exchange(device, auth)
            self.assertTrue(self.assert_node_hello(response) == device_token)
            await ws.close()
        for auth, options in (({"token": access, "deviceToken": device_token}, {"signed_token": device_token}),
                              ({"token": access, "deviceToken": secrets.token_urlsafe(32)}, {}),
                              ({"token": secrets.token_urlsafe(32), "deviceToken": device_token}, {}),
                              ({"token": access}, {"signing_key": Ed25519PrivateKey.generate()})):
            ws, response = await self.exchange(device, auth, **options)
            self.assertIs(response["ok"], False)
            self.assertEqual((await ws.receive(timeout=2)).type, WSMsgType.CLOSE)
        for auth in ({"token": access}, {"deviceToken": device_token}):
            ws, response = await self.exchange(DeviceFixture(), auth)
            self.assertIs(response["ok"], False)
            await ws.close()

    async def test_access_invite_rotation_and_revoke_remove_both_credentials(self):
        device = DeviceFixture()
        old = await self.new_access()
        req = await self.request_access_pair(device, old)
        device, ws, access, credential = await self.enroll_access(device)
        self.assertEqual((await self.approve(req, device.id))[0], 404)
        self.assertEqual((await self.api("POST", "pair/access", self.admin,
                                         json={"accessToken": secrets.token_urlsafe(32)}))[0], 409)
        self.assertEqual(await self.api("POST", "pair/revoke", self.admin, json={"deviceId": device.id}),
                         (200, {"revoked": True}))
        self.assertEqual((await ws.receive(timeout=2)).type, WSMsgType.CLOSE)
        for auth in ({"token": access}, {"token": old}, {"deviceToken": credential}):
            ws, response = await self.exchange(device, auth)
            self.assertFalse(response["ok"])
            self.assertNotEqual(response["error"]["code"], "NOT_PAIRED")
            await ws.close()
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))

    async def test_admin_status_reports_online_capability_without_secrets(self):
        self.assertEqual((await self.api("GET", "pair/status", self.reader))[0], 401)
        self.assertEqual(await self.api("GET", "pair/status", self.admin),
                         (200, {"deviceId": None, "connected": False, "commands": []}))
        dev, ws, *_ = await self.enroll_access()
        self.assertEqual(await self.api("GET", "pair/status", self.admin),
                         (200, {"deviceId": dev.id, "connected": True, "commands": ["memomind.control"]}))
        await ws.close()
        self.assertEqual(await self.api("GET", "pair/status", self.admin),
                         (200, {"deviceId": dev.id, "connected": False, "commands": []}))

    async def test_access_registration_refuses_local_credentials_and_obvious_weak_values(self):
        for value in (self.admin, self.reader, "z" * 43):
            self.assertEqual(await self.api("POST", "pair/access", self.admin, json={"accessToken": value}),
                             (400, {"error": "INVALID_ACCESS_TOKEN"}))
