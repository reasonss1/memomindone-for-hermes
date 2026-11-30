import asyncio
import errno
import json
import os
import signal
import stat
import sys
import tempfile
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from unittest.mock import patch

import aiohttp

from memomind_bridge.server import run_bridge
from tests.test_access import AccessFixture
from tests.test_pairing import DeviceFixture

ROOT = Path(__file__).resolve().parents[1]

# New interpreter and independently acquired lock, with no inherited credentials.
WORKER = """
import asyncio
import os
import signal
import sys
from pathlib import Path
from memomind_bridge.server import Settings, run_bridge
from memomind_bridge.state import StateError

async def serve():
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    settings = Settings(os.environ['TEST_ADMIN'], os.environ['TEST_READ'])
    async with run_bridge(settings, 0, state_dir=Path(sys.argv[1]), proxy_port=0) as (local, _):
        print(local, flush=True)
        await stop.wait()

try:
    asyncio.run(serve())
except StateError:
    print('STATE_UNAVAILABLE', flush=True)
    sys.exit(1)
"""


class PersistentTests(AccessFixture):
    @asynccontextmanager
    async def worker(self, state):
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-B", "-c", WORKER, str(state), cwd=ROOT,
            env={"TEST_ADMIN": self.admin, "TEST_READ": self.reader, "HOME": str(state.parent)},
            stdout=asyncio.subprocess.PIPE,
        )
        try:
            assert process.stdout is not None
            ready = (await asyncio.wait_for(process.stdout.readline(), 5)).strip()
            if ready == b"STATE_UNAVAILABLE":
                self.assertEqual(await asyncio.wait_for(process.wait(), 5), 1)
                yield process, None
            else:
                self.assertTrue(ready.isdigit(), "state test listener never reported readiness")
                yield process, int(ready)
        finally:
            if process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), 5)
                except TimeoutError:
                    process.kill()
                    await process.wait()
                    self.fail("state test listener did not stop")

    @contextmanager
    def fail_write(self, state, phase):
        """Real replacement, then EIO on directory sync rather than file sync."""
        if phase == "replace":
            with patch("memomind_bridge.state.os.replace", side_effect=OSError(errno.EIO, "injected")) as replace:
                yield
            self.assertTrue(replace.called)
            return
        target = state / "device.json"
        old = target.read_bytes() if target.exists() else None
        directory, real_fsync = state.stat(), os.fsync
        reached = []

        def fsync(fd):
            if os.path.samestat(os.fstat(fd), directory) and target.exists() and target.read_bytes() != old:
                reached.append(True)
                raise OSError(errno.EIO, "injected after replace")
            return real_fsync(fd)

        with patch("memomind_bridge.state.os.fsync", side_effect=fsync):
            yield
        self.assertTrue(reached, "the new file was never installed before directory fsync")

    async def assert_unavailable_now(self, device, *auths):
        for method, path, token in (("GET", "pair/status", self.admin), ("POST", "volume", self.reader)):
            with self.subTest(path=path):
                self.assertEqual(await self.api(method, path, token), (503, {"error": "STATE_UNAVAILABLE"}))
        for auth in auths:
            with self.subTest(auth_field=next(iter(auth))):
                with self.assertRaises(aiohttp.WSServerHandshakeError) as caught:
                    ws, res = await self.exchange(device, auth)
                    await ws.close()
                    self.fail(f"unavailable listener accepted upgrade (authenticated: {res['ok']})")
                self.assertEqual(caught.exception.status, 503)

    async def assert_unavailable_on_restart(self, state, device, *auths):
        async with self.worker(state) as (_, port):
            if port is not None:
                self.base = f"http://127.0.0.1:{port}"
                for auth in auths:
                    with self.subTest(restart_auth_field=next(iter(auth))):
                        ws, res = await self.exchange(device, auth)
                        await ws.close()
                        self.assertIs(res["ok"], False, "restart authenticated an unconfirmed identity")
            self.assertIsNone(port, "restart opened listeners with unconfirmed state")

    async def test_restart_keeps_completed_grant_and_revoke_survives_restart(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as root:
            state = Path(root) / "state"
            async with self.worker(state) as (process, port):
                self.assertIsNotNone(port)
                self.base = f"http://127.0.0.1:{port}"
                device, ws, access, node_token = await self.enroll_access()
                await ws.close()
                self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((state / "device.json").stat().st_mode), 0o600)
                stored = (state / "device.json").read_bytes()
                for token in (self.admin, self.reader, access, node_token):
                    self.assertTrue(token.encode() not in stored)
                self.assertEqual(json.loads(stored)["grant"]["deviceId"], device.id)
            self.assertEqual(process.returncode, 0)

            async with self.worker(state) as (process, port):
                self.assertIsNotNone(port)
                self.base = f"http://127.0.0.1:{port}"
                self.assertEqual(await self.api("GET", "pair/status", self.admin),
                                 (200, {"deviceId": device.id, "connected": False, "commands": []}))
                for auth in ({"deviceToken": node_token}, {"token": access}):
                    wrong, refused = await self.exchange(device, auth, signing_key=DeviceFixture().key)
                    self.assertIs(refused["ok"], False)
                    await wrong.close()
                    ws, hello = await self.exchange(device, auth)
                    self.assertTrue(self.assert_node_hello(hello) == node_token)
                    await ws.close()
                self.assertEqual((await self.api("POST", "pair/revoke", self.admin,
                                                 json={"deviceId": device.id}))[0], 200)
                self.assertEqual(json.loads((state / "device.json").read_bytes()), {"version": 2, "grant": None})
            self.assertEqual(process.returncode, 0)

            async with self.worker(state) as (_, port):
                self.assertIsNotNone(port)
                self.base = f"http://127.0.0.1:{port}"
                for auth in ({"token": access}, {"deviceToken": node_token}):
                    ws, response = await self.exchange(device, auth)
                    self.assertIs(response["ok"], False)
                    await ws.close()
                # Even if the operator reuses the same access secret, a new approval gets a new device token.
                await self.new_access(access)
                req = await self.request_access_pair(device, access)
                self.assertEqual((await self.approve(req, device.id))[0], 200)
                ws, response = await self.exchange(device, {"token": access})
                self.assertTrue(self.assert_node_hello(response) != node_token)
                await ws.close()
                ws, response = await self.exchange(device, {"deviceToken": node_token})
                self.assertFalse(response["ok"])
                await ws.close()

    async def test_pending_and_pre_redeem_approval_are_not_persisted(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as root:
            state = Path(root) / "state"
            device = DeviceFixture()
            async with run_bridge(self.settings, 0, state_dir=state) as (port, _):
                self.base = f"http://127.0.0.1:{port}"
                access = await self.new_access()
                req = await self.request_access_pair(device, access)
                self.assertEqual((await self.approve(req, device.id))[0], 200)
            async with run_bridge(self.settings, 0, state_dir=state) as (port, _):
                self.base = f"http://127.0.0.1:{port}"
                self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))
                self.assertEqual((await self.approve(req, device.id))[0], 404)
                ws, response = await self.exchange(device, {"token": access})
                self.assertIs(response["ok"], False)
                await ws.close()

    async def test_state_lock_prevents_two_bridges_from_using_the_same_grant(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as root:
            state = Path(root) / "state"
            async with run_bridge(self.settings, 0, state_dir=state):
                with self.assertRaisesRegex(ValueError, 'STATE_UNAVAILABLE'):
                    async with run_bridge(self.settings, 0, state_dir=state):
                        self.fail("state lock was not acquired exclusively")
            async with run_bridge(self.settings, 0, state_dir=state):
                pass

    async def test_invalid_state_modes_links_nonregular_and_corruption_refuse_startup(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as root:
            root = Path(root)
            state = root / "state"
            state.mkdir(0o700)
            link = root / "other"
            link.symlink_to(state)
            with self.assertRaisesRegex(ValueError, 'STATE_UNAVAILABLE'):
                async with run_bridge(self.settings, 0, state_dir=link):
                    self.fail("symlink directory was accepted")
            state.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'STATE_UNAVAILABLE'):
                async with run_bridge(self.settings, 0, state_dir=state):
                    self.fail("non-private directory was accepted")
            state.chmod(0o700)
            file = state / "device.json"
            target = state / "target"
            target.write_text('{"version":2,"grant":null}')
            target.chmod(0o600)
            for kind in ("symlink", "hardlink", "fifo", "wide", "malformed", "oversized", "schema", "legacy"):
                with self.subTest(kind=kind):
                    if kind == "symlink":
                        file.symlink_to(target)
                    elif kind == "hardlink":
                        os.link(target, file)
                    elif kind == "fifo":
                        os.mkfifo(file, 0o600)
                    else:
                        file.write_text({"wide": '{"version":2,"grant":null}', "malformed": "{!",
                                         "oversized": " " * 8192, "schema": '{"version":true,"grant":null}',
                                         "legacy": '{"version":1,"grant":null}'}[kind])
                        file.chmod(0o644 if kind == "wide" else 0o600)
                    with self.assertRaisesRegex(ValueError, 'STATE_UNAVAILABLE'):
                        async with run_bridge(self.settings, 0, state_dir=state):
                            self.fail("unsafe state file was accepted")
                    file.unlink()

    async def test_state_directory_must_sync_before_either_listener_opens(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as root:
            state = Path(root) / "state"
            state.mkdir(0o700)
            directory, real_fsync = state.stat(), os.fsync

            def fsync(fd):
                if os.path.samestat(os.fstat(fd), directory):
                    raise OSError(errno.EIO, "injected failure arming state")
                return real_fsync(fd)

            with patch("memomind_bridge.state.os.fsync", side_effect=fsync):
                with self.assertRaisesRegex(ValueError, "STATE_UNAVAILABLE"):
                    async with run_bridge(self.settings, 0, state_dir=state, proxy_port=0):
                        self.fail("listeners started without a durable state guard")

    async def test_successful_replace_then_failed_sync_does_not_admit_after_restart(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as root:
            state = Path(root) / "state"
            async with run_bridge(self.settings, 0, state_dir=state) as (port, _):
                self.base = f"http://127.0.0.1:{port}"
                device = DeviceFixture()
                access = await self.new_access()
                req = await self.request_access_pair(device, access)
                self.assertEqual((await self.approve(req, device.id))[0], 200)
                with self.fail_write(state, "directory-fsync"):
                    ws, response = await self.exchange(device, {"token": access})
                    self.assertIs(response["ok"], False)
                    self.assertEqual(response["error"]["details"]["code"], "STATE_UNAVAILABLE")
                    await ws.close()
                # The failed response does not mean the rename didn't happen.
                self.assertEqual(json.loads((state / "device.json").read_bytes())["grant"]["deviceId"], device.id)
                self.assertEqual(list(state.glob(".device-*")), [])
                await self.assert_unavailable_now(device, {"token": access})
            await self.assert_unavailable_on_restart(state, device, {"token": access})

    async def test_failed_revoke_disconnects_and_quarantines_both_credentials_on_restart(self):
        for phase in ("replace", "directory-fsync"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory(dir=ROOT) as root:
                state = Path(root) / "state"
                async with run_bridge(self.settings, 0, state_dir=state) as (port, _):
                    self.base = f"http://127.0.0.1:{port}"
                    device, ws, access, credential = await self.enroll_access()
                    auths = ({"token": access}, {"deviceToken": credential})
                    waiting, challenge = await self.socket()
                    with self.fail_write(state, phase):
                        self.assertEqual(await self.api("POST", "pair/revoke", self.admin, json={"deviceId": device.id}),
                                         (503, {"error": "STATE_UNAVAILABLE"}))
                    self.assertEqual((await ws.receive(timeout=2)).type, aiohttp.WSMsgType.CLOSE)
                    on_disk = json.loads((state / "device.json").read_bytes())["grant"]
                    if phase == "replace":
                        self.assertEqual(on_disk["deviceId"], device.id)
                    else:
                        self.assertIsNone(on_disk)  # Visible tombstone, not a confirmed durable revoke.
                    self.assertEqual(list(state.glob(".device-*")), [])
                    # Even a challenge issued before the fault must not authenticate afterward.
                    await waiting.send_json(device.connect(challenge, auths[1]))
                    self.assertEqual((await waiting.receive_json(timeout=2))["error"]["details"]["code"],
                                     "STATE_UNAVAILABLE")
                    await waiting.close()
                    await self.assert_unavailable_now(device, *auths)
                await self.assert_unavailable_on_restart(state, device, *auths)

    async def test_killed_process_is_quarantined_even_after_successful_save(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as root:
            state = Path(root) / "state"
            async with self.worker(state) as (process, port):
                self.assertIsNotNone(port)
                self.base = f"http://127.0.0.1:{port}"
                device, ws, access, credential = await self.enroll_access()
                await ws.close()
                process.kill()  # Only the child bound to the temporary test state and ports.
                self.assertEqual(await asyncio.wait_for(process.wait(), 5), -signal.SIGKILL)
            await self.assert_unavailable_on_restart(state, device, {"token": access}, {"deviceToken": credential})
