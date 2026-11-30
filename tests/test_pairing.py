import asyncio
import base64
import hashlib
import json
import secrets
from time import time

import aiohttp
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.test_boundary import LoopbackCase


def request(method, params=None, request_id="rpc-1"):
    return {"type": "req", "id": request_id, "method": method, "params": params or {}}


def url64(blob):
    return base64.urlsafe_b64encode(blob).rstrip(b"=").decode("ascii")


class DeviceFixture:
    """Independent wire client based on the pinned Gateway schemas; not the MemoMind App."""

    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw()
        self.id = hashlib.sha256(self.public).hexdigest()

    def connect(self, challenge, auth, *, commands=("memomind.control",), role="node", mode="node",
                scopes=(), version=4, signed_at=None, signing_key=None, signature_version=3, signed_token=None):
        nonce = challenge["payload"]["nonce"]
        stamp = challenge["payload"]["ts"] if signed_at is None else signed_at
        # Signed format v3 is independent of the gateway wire protocol version.
        token = auth.get("token", auth.get("deviceToken", auth.get("bootstrapToken", "")))
        if signed_token is not None:
            token = signed_token
        message = f"v{signature_version}|{self.id}|openclaw-ios|{mode}|{role}|{','.join(scopes)}|{stamp}|{token}|{nonce}"
        if signature_version == 3:
            message += "|ios|iphone"
        return request("connect", {
            "minProtocol": version, "maxProtocol": version,
            "client": {"id": "openclaw-ios", "version": "fixture.1", "platform": "iOS",
                       "deviceFamily": "iPhone", "mode": mode},
            "caps": [], "role": role, "scopes": list(scopes), "commands": list(commands),
            "auth": auth,
            "device": {"id": self.id, "publicKey": url64(self.public), "signedAt": stamp,
                       "nonce": nonce, "signature": url64((signing_key or self.key).sign(message.encode()))},
        })


class PairFixture(LoopbackCase):
    async def start(self):
        status, body = await self.api("POST", "pair/start", self.admin)
        self.assertEqual(status, 201)
        code = body["setupCode"]
        contents = json.loads(base64.urlsafe_b64decode(code + "=" * (-len(code) % 4)))
        self.assertEqual(set(contents), {"url", "bootstrapToken"})
        self.assertEqual(contents["url"], f"ws://127.0.0.1:{self.port}/")
        return contents["bootstrapToken"]

    async def socket(self):
        ws = await self.enterAsyncContext(self.http.ws_connect(self.base + "/"))
        challenge = await ws.receive_json(timeout=2)
        self.assertEqual((challenge["type"], challenge["event"]), ("event", "connect.challenge"))
        self.assertIs(type(challenge["payload"]["ts"]), int)
        return ws, challenge

    async def exchange(self, dev, auth, **kwargs):
        ws, challenge = await self.socket()
        await ws.send_json(dev.connect(challenge, auth, **kwargs))
        return ws, await ws.receive_json(timeout=2)

    async def ask_pair(self, dev, bootstrap, **kwargs):
        ws, res = await self.exchange(dev, {"bootstrapToken": bootstrap}, **kwargs)
        self.assertEqual(res["error"]["code"], "NOT_PAIRED")
        details = res["error"]["details"]
        self.assertEqual(details["code"], "PAIRING_REQUIRED")
        self.assertEqual(details["deviceId"], dev.id)
        msg = await ws.receive(timeout=2)
        self.assertEqual(msg.type, aiohttp.WSMsgType.CLOSE)
        self.assertEqual(msg.data, 1008)
        return details["requestId"]

    async def approve(self, request_id, device_id, token=None):
        return await self.api("POST", "pair/approve", self.admin if token is None else token,
                              json={"requestId": request_id, "deviceId": device_id})

    async def enroll(self, dev=None):
        dev = dev or DeviceFixture()
        boot = await self.start()
        pending = await self.ask_pair(dev, boot)
        status, _ = await self.approve(pending, dev.id)
        self.assertEqual(status, 200)
        ws, res = await self.exchange(dev, {"bootstrapToken": boot})
        self.assertIs(res["ok"], True)
        hello = res["payload"]
        self.assertEqual((hello["type"], hello["protocol"]), ("hello-ok", 4))
        self.assertEqual((hello["auth"]["role"], hello["auth"]["scopes"]), ("node", []))
        self.assertNotIn("deviceTokens", hello["auth"])
        return dev, ws, boot, hello["auth"]["deviceToken"]


class PairingTests(PairFixture):
    async def test_no_pair_request_without_bootstrap_and_valid_device_proof(self):
        bootstrap = await self.start()
        dev = DeviceFixture()
        for auth, kwargs in (({}, {}), ({"bootstrapToken": secrets.token_urlsafe(32)}, {}),
                             ({"bootstrapToken": bootstrap}, {"signing_key": Ed25519PrivateKey.generate()})):
            ws, res = await self.exchange(dev, auth, **kwargs)
            self.assertFalse(res["ok"])
            self.assertNotEqual(res["error"]["code"], "NOT_PAIRED")
            self.assertEqual((await ws.receive(timeout=2)).type, aiohttp.WSMsgType.CLOSE)
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))

    async def test_matching_explicit_approval_required_and_invite_is_bound_to_first_key(self):
        bootstrap = await self.start()
        dev, other = DeviceFixture(), DeviceFixture()
        req = await self.ask_pair(dev, bootstrap, commands=("memomind.control", "system.run"))
        self.assertEqual((await self.approve(req, dev.id, self.reader))[0], 401)
        self.assertEqual((await self.approve(req, other.id))[0], 404)
        self.assertEqual(await self.ask_pair(dev, bootstrap), req)
        _, foreign = await self.exchange(other, {"bootstrapToken": bootstrap})
        self.assertEqual(foreign["error"]["code"], "INVALID_REQUEST")
        status, body = await self.api("GET", "pair/pending", self.admin)
        self.assertEqual(status, 200)
        self.assertEqual(body, {"pending": {"requestId": req, "deviceId": dev.id,
                                            "command": "memomind.control", "approved": False}})
        self.assertEqual((await self.api("POST", "volume", self.reader))[0], 503)
        self.assertEqual((await self.approve(req, dev.id))[0], 200)
        self.assertEqual((await self.approve(req, dev.id))[0], 409)
        self.assertEqual((await self.api("POST", "volume", self.reader))[0], 503)
        _, ok = await self.exchange(dev, {"bootstrapToken": bootstrap})
        self.assertTrue(ok["ok"])
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))
        self.assertEqual((await self.api("POST", "pair/start", self.admin))[0], 409)

    async def test_replays_of_signed_connect_and_redeemed_invite_are_denied(self):
        dev, first, boot, token = await self.enroll()
        await first.close()
        a, a_challenge = await self.socket()
        frame = dev.connect(a_challenge, {"token": token, "deviceToken": token})
        await a.send_json(frame)
        self.assertTrue((await a.receive_json(timeout=2))["ok"])
        await a.close()
        b, b_challenge = await self.socket()
        self.assertNotEqual(a_challenge["payload"]["nonce"], b_challenge["payload"]["nonce"])
        await b.send_json(frame)
        res = await b.receive_json(timeout=2)
        self.assertEqual(res["error"]["details"]["code"], "DEVICE_AUTH_NONCE_MISMATCH")
        await b.close()
        for device, auth in ((dev, {"bootstrapToken": boot}), (DeviceFixture(), {"deviceToken": token}),
                             (dev, {"deviceToken": secrets.token_urlsafe(32)}),
                             (dev, {"token": token, "deviceToken": secrets.token_urlsafe(32)})):
            denied, res = await self.exchange(device, auth)
            self.assertFalse(res["ok"])
            await denied.close()
        _, valid = await self.exchange(dev, {"deviceToken": token})
        self.assertTrue(valid["ok"])

    async def test_role_scope_protocol_and_missing_capability_do_not_create_grant(self):
        boot = await self.start()
        dev = DeviceFixture()
        for claims in ({"role": "operator"}, {"mode": "backend"}, {"scopes": ["operator.admin"]},
                       {"commands": ["system.run"]}, {"version": 3},
                       {"signed_at": int(time() * 1000) - 300_000}):
            with self.subTest(claims=claims):
                ws, res = await self.exchange(dev, {"bootstrapToken": boot}, **claims)
                self.assertFalse(res["ok"])
                self.assertNotEqual(res["error"]["code"], "NOT_PAIRED")
                await ws.close()
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))

    async def test_invalid_device_frame_and_pre_auth_invoke_are_refused(self):
        boot = await self.start()
        dev = DeviceFixture()
        ws, challenge = await self.socket()
        hello = dev.connect(challenge, {"bootstrapToken": boot})
        del hello["params"]["device"]
        await ws.send_json(hello)
        self.assertFalse((await ws.receive_json(timeout=2))["ok"])
        await ws.close()
        ws, _ = await self.socket()
        await ws.send_json(request("node.invoke.result", {"id": "unknown", "nodeId": dev.id, "ok": True}))
        self.assertFalse((await ws.receive_json(timeout=2))["ok"])
        await ws.close()
        ws, _ = await self.socket()
        await ws.send_str('{"type":"req","id":"dupe","method":"connect","method":"node.invoke.result"}')
        self.assertEqual((await ws.receive(timeout=2)).type, aiohttp.WSMsgType.CLOSE)
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))

    async def test_unknown_join_cannot_replace_live_node_and_revoke_cuts_off_token(self):
        dev, ws, _, token = await self.enroll()
        _, dup = await self.exchange(dev, {"token": token})
        self.assertFalse(dup["ok"])
        self.assertEqual(dup["error"]["details"]["code"], "NODE_ALREADY_CONNECTED")
        self.assertEqual((await self.api("POST", "pair/revoke", self.reader, json={"deviceId": dev.id}))[0], 401)
        self.assertEqual((await self.api("POST", "pair/revoke", self.admin, json={"deviceId": dev.id}))[0], 200)
        self.assertEqual((await ws.receive(timeout=2)).type, aiohttp.WSMsgType.CLOSE)
        _, refused = await self.exchange(dev, {"token": token})
        self.assertFalse(refused["ok"])
        self.assertEqual((await self.api("POST", "volume", self.reader))[0], 503)

    async def test_rotating_invite_invalidates_pending_and_old_bootstrap(self):
        boot = await self.start()
        dev = DeviceFixture()
        req = await self.ask_pair(dev, boot)
        new = await self.start()
        self.assertEqual((await self.approve(req, dev.id))[0], 404)
        _, old = await self.exchange(dev, {"bootstrapToken": boot})
        self.assertNotEqual(old["error"]["code"], "NOT_PAIRED")
        self.assertNotEqual(await self.ask_pair(dev, new), req)


class PairingExpiryTests(PairFixture):
    settings_overrides = {"invite_ttl_s": 0.3, "connect_timeout_s": 0.15}

    async def test_approved_enrollment_must_still_redeem_before_expiry(self):
        boot, dev = await self.start(), DeviceFixture()
        req = await self.ask_pair(dev, boot)
        self.assertEqual((await self.approve(req, dev.id))[0], 200)
        await asyncio.sleep(0.35)
        _, res = await self.exchange(dev, {"bootstrapToken": boot})
        self.assertFalse(res["ok"])
        self.assertEqual((await self.approve(req, dev.id))[0], 404)
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))

    async def test_idle_socket_must_connect_before_handshake_timeout(self):
        ws, _ = await self.socket()
        self.assertEqual((await ws.receive(timeout=1)).type, aiohttp.WSMsgType.CLOSE)
