import asyncio
import ipaddress
import os
import shutil
import socket
import ssl
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from time import monotonic
from unittest.mock import patch

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from memomind_bridge.server import run_bridge
from tests.test_access import AccessFixture
from tests.test_pairing import DeviceFixture, request

ROOT = Path(__file__).resolve().parents[1]
CADDY = shutil.which("caddy")


class WssTests(AccessFixture):
    async def backend(self, folder):
        local, node = await self.enterAsyncContext(run_bridge(self.settings, 0, state_dir=folder / "state", proxy_port=0))
        self.base = f"http://127.0.0.1:{local}"
        return f"http://127.0.0.1:{node}"

    async def proxy_socket(self, url, *, forwarded_for="192.0.2.1"):
        ws = await self.enterAsyncContext(self.http.ws_connect(url + "/memomind/ws", headers={
            "X-Forwarded-Proto": "https", "X-Forwarded-For": forwarded_for,
        }))
        challenge = await ws.receive_json(timeout=2)
        self.assertEqual(challenge["event"], "connect.challenge")
        return ws, challenge

    async def test_idle_proxy_handshakes_cannot_take_local_slots_or_interrupt_qv(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))
        url = await self.backend(folder)
        for _ in range(2):
            await self.proxy_socket(url)
        with self.assertRaises(aiohttp.WSServerHandshakeError) as caught:
            await self.proxy_socket(url)
        self.assertEqual(caught.exception.status, 503)

        _, ws, *_ = await self.enroll_access()
        call, invoke = await self.begin(ws)
        await self.result(ws, invoke, payload={"v": 42})
        self.assertEqual(await call, (200, {"volume": 42}))

    async def test_proxy_upgrade_rate_is_bounded_even_when_clients_disconnect_and_headers_vary(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))
        url = await self.backend(folder)
        device, ws, _, credential = await self.enroll_access()
        await ws.close()
        with patch("memomind_bridge.server.monotonic", return_value=monotonic()) as clock:
            for _ in range(3):
                async with self.http.get(url + "/memomind/ws", headers={"X-Forwarded-Proto": "https"}) as res:
                    self.assertEqual(res.status, 400)  # Non-upgrades don't spend handshake budget.
            for i in range(24):
                idle, _ = await self.proxy_socket(url, forwarded_for=f"192.0.2.{1 + i}")
                await idle.close()
            with self.assertRaises(aiohttp.WSServerHandshakeError) as caught:
                await self.proxy_socket(url, forwarded_for="192.0.2.100")
            self.assertEqual(caught.exception.status, 429)

            ws, res = await self.exchange(device, {"deviceToken": credential})
            self.assertTrue(self.assert_node_hello(res) == credential)
            await ws.close()

            clock.return_value += 10
            ws, challenge = await self.proxy_socket(url)
            await ws.send_json(device.connect(challenge, {"deviceToken": credential}))
            self.assertTrue(self.assert_node_hello(await ws.receive_json(timeout=2)) == credential)
            await ws.close()

    async def test_separate_opt_in_listener_has_no_local_api_or_insecure_upgrade(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))
        url = await self.backend(temp)
        for path in ("/local/v1/pair/pending", "/local/v1/pair/status", "/local/v1/volume", "/sse"):
            async with self.http.get(url + path, headers={"X-Forwarded-Proto": "https",
                                                          "Authorization": f"Bearer {self.admin}"}) as res:
                self.assertEqual(res.status, 404)
        for host, headers, status in ((self.base, {"X-Forwarded-Proto": "https"}, 403),
                                      (url, {}, 403), (url, {"X-Forwarded-Proto": "http"}, 403),
                                      (url, {"X-Forwarded-Proto": "https", "Origin": "https://example.test"}, 403)):
            with self.assertRaises(aiohttp.WSServerHandshakeError) as error:
                async with self.http.ws_connect(host + "/memomind/ws", headers=headers):
                    self.fail("unexpected WS upgrade")
            self.assertEqual(error.exception.status, status)
        with self.assertRaises(ValueError):
            async with run_bridge(self.settings, 0, proxy_port=0):
                self.fail("proxy should require persistent state")

    async def test_real_caddy_tls_to_gateway_v3_pairing_and_qv(self):
        if not CADDY:
            self.skipTest("Caddy 2.11+ is optional for the real TLS proxy test")
        folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))
        backend = await self.backend(folder)
        tls = await self.proxy(folder, backend.removeprefix("http://"))
        dev = DeviceFixture()
        access = await self.new_access()

        async def connection(path="/memomind/ws", **kwargs):
            ws = await self.enterAsyncContext(self.http.ws_connect(tls + path, ssl=self.tls_context, **kwargs))
            return ws, await ws.receive_json(timeout=2)

        # No TLS verification bypass, no plaintext or browser upgrade and no side routes.
        with self.assertRaises(aiohttp.ClientConnectorCertificateError):
            async with self.http.ws_connect(tls + "/memomind/ws"):
                self.fail("test certificate was unexpectedly trusted")
        with self.assertRaises(aiohttp.WSServerHandshakeError):
            async with self.http.ws_connect(tls.replace("wss://", "ws://") + "/memomind/ws"):
                self.fail("plaintext WS was accepted")
        for path in ("/local/v1/pair/status", "/memomind/ws?token=placeholder", "/sse"):
            with self.assertRaises(aiohttp.WSServerHandshakeError):
                await connection(path)
        with self.assertRaises(aiohttp.WSServerHandshakeError):
            await connection(headers={"Origin": "https://example.test"})
        for auth, kwargs in (({}, {}), ({"token": self.admin}, {}), ({"token": access}, {"version": 2}),
                             ({"token": access}, {"role": "operator"}),
                             ({"token": access}, {"signing_key": DeviceFixture().key})):
            ws, challenge = await connection()
            await ws.send_json(dev.connect(challenge, auth, **({"version": 3} | kwargs)))
            failure = await ws.receive_json(timeout=2)
            self.assertIs(failure["ok"], False)
            self.assertNotEqual(failure["error"]["code"], "NOT_PAIRED")
            self.assertEqual((await ws.receive(timeout=2)).type, aiohttp.WSMsgType.CLOSE)
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))

        ws, challenge = await connection()
        first = dev.connect(challenge, {"token": access}, version=3)
        await ws.send_json(first)
        pending = await ws.receive_json(timeout=2)
        self.assertEqual(pending["error"]["code"], "NOT_PAIRED")
        request_id = pending["error"]["details"]["requestId"]
        await ws.close()
        self.assertEqual((await self.approve(request_id, dev.id))[0], 200)
        ws, _ = await connection()
        await ws.send_json(first)
        self.assertEqual((await ws.receive_json(timeout=2))["error"]["details"]["code"], "DEVICE_AUTH_NONCE_MISMATCH")
        await ws.close()
        ws, challenge = await connection()
        await ws.send_json(dev.connect(challenge, {"token": access}, version=3))
        node_token = self.assert_node_hello(await ws.receive_json(timeout=2), protocol=3)
        await ws.close()
        ws, challenge = await connection()
        await ws.send_json(dev.connect(challenge, {"deviceToken": node_token, "token": access}, version=3))
        self.assertTrue(self.assert_node_hello(await ws.receive_json(timeout=2), protocol=3) == node_token)
        await ws.send_json(request("chat.send"))
        self.assertEqual((await ws.receive_json(timeout=2))["error"]["details"]["code"], "METHOD_NOT_ALLOWED")
        call, invoke = await self.begin(ws)
        await self.result(ws, invoke, payload={"v": 35})
        self.assertEqual(await call, (200, {"volume": 35}))
        call, invoke = await self.begin(ws)
        await self.result(ws, invoke, payload={"ack": True})
        self.assertEqual(await call, (502, {"error": "INVALID_RESULT"}))
        call, _ = await self.begin(ws)
        await ws.close()
        self.assertEqual(await call, (503, {"error": "NODE_OFFLINE"}))

    async def proxy(self, folder, upstream):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback-test")])
        now = datetime.now(UTC)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(minutes=10))
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), False)
                .sign(key, hashes.SHA256()))
        (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        fd = os.open(folder / "key.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        (folder / "Caddyfile").write_text(f'''{{
    admin off
    persist_config off
    auto_https off
    servers {{
        protocols h1
    }}
}}
https://127.0.0.1:{port} {{
    bind 127.0.0.1
    tls cert.pem key.pem
    import {ROOT / "examples/memomind-wss.caddy"} {upstream}
}}
''')
        process = await asyncio.create_subprocess_exec(
            CADDY, "run", "--config", "Caddyfile", "--adapter", "caddyfile", cwd=folder,
            env={"HOME": str(folder), "XDG_CONFIG_HOME": str(folder), "XDG_DATA_HOME": str(folder)},
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
        )

        async def stop():
            if process.returncode is None:
                process.terminate()
            try:
                await asyncio.wait_for(process.communicate(), 3)
            except TimeoutError:
                process.kill()
                await process.communicate()

        self.addAsyncCleanup(stop)
        self.tls_context = ssl.create_default_context(cafile=str(folder / "cert.pem"))
        for _ in range(50):
            if process.returncode is not None:
                _, err = await process.communicate()
                self.fail(f"isolated Caddy failed to start: {err.decode()}")
            try:
                async with self.http.get(f"https://127.0.0.1:{port}/no-route", ssl=self.tls_context) as res:
                    self.assertEqual(res.status, 404)
                    return f"wss://127.0.0.1:{port}"
            except aiohttp.ClientConnectorError:
                await asyncio.sleep(0.04)
        self.fail("isolated Caddy did not reach readiness")
