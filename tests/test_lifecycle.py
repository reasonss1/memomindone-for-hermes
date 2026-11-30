import asyncio
import json
import signal
import socket
import sys
import tempfile
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

import aiohttp

from tests.test_access import AccessFixture
from tests.test_pairing import DeviceFixture

ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"


@contextmanager
def reserved_port(*, listening=False):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LOOPBACK, 0))
        if listening:
            sock.listen()
        yield sock, sock.getsockname()[1]


def free_ports():
    with reserved_port() as (_, local), reserved_port() as (_, proxy):
        return local, proxy


class LifecycleTests(AccessFixture):
    def state_path(self):
        return Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT))) / "state"

    @asynccontextmanager
    async def child(self, state, local, proxy=None, *, mode="plain"):
        args = ["--port", str(local), "serve", "--persist"]
        if proxy is not None:
            args += ["--proxy-ws-port", str(proxy)]
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-B", "-m", "tests.lifecycle_worker", str(state), mode, *args, cwd=ROOT,
            env={"MEMOMIND_ADMIN_TOKEN": self.admin, "MEMOMIND_READ_TOKEN": self.reader,
                 "HOME": str(state.parent), "TMPDIR": str(state.parent)},
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            yield process
        finally:
            if process.returncode is None:
                process.kill()
                await process.communicate()

    async def line(self, process, expected):
        assert process.stdout is not None
        self.assertEqual((await asyncio.wait_for(process.stdout.readline(), 5)).strip(), expected.encode())

    async def resume(self, process):
        assert process.stdin is not None
        process.stdin.write(b"continue\n")
        await process.stdin.drain()

    async def exit_with(self, process, code, *, err=b""):
        stdout, stderr = await asyncio.wait_for(process.communicate(), 5)
        self.assertEqual(process.returncode, code, stderr.decode(errors="replace"))
        self.assertEqual(stderr.strip(), err)
        self.assertEqual(stdout, b"")

    async def ready(self, process, local, proxy=None):
        await self.line(process, f"MemoMind bridge listening on {LOOPBACK}:{local}")
        self.base = f"http://{LOOPBACK}:{local}"
        if proxy is not None:
            await self.line(process, f"WSS proxy backend on {LOOPBACK}:{proxy} (same-host proxy only)")

    async def rejected_on_restart(self, state, local, proxy):
        self.assertTrue((state / ".active").exists())
        async with self.child(state, local, proxy) as second:
            await self.exit_with(second, 1, err=b"STATE_UNAVAILABLE")

    async def assert_not_listening(self, *ports):
        for port in ports:
            with self.assertRaises(ConnectionRefusedError):
                _, stream = await asyncio.wait_for(asyncio.open_connection(LOOPBACK, port), 2)
                stream.close()
                await stream.wait_closed()

    async def test_sigint_drains_both_listeners_and_preserves_grant_on_restart(self):
        state, (local, proxy) = self.state_path(), free_ports()
        async with self.child(state, local, proxy) as process:
            await self.ready(process, local, proxy)
            device, node, access, credential = await self.enroll_access()
            pending = await self.enterAsyncContext(self.http.ws_connect(
                f"http://{LOOPBACK}:{proxy}/memomind/ws", headers={"X-Forwarded-Proto": "https"},
            ))
            self.assertEqual((await pending.receive_json(timeout=2))["event"], "connect.challenge")
            call, _ = await self.begin(node)
            self.assertTrue((state / ".active").exists())
            process.send_signal(signal.SIGINT)
            for ws in (node, pending):
                self.assertEqual((await ws.receive(timeout=2)).type, aiohttp.WSMsgType.CLOSE)
            self.assertEqual(await call, (503, {"error": "NODE_OFFLINE"}))
            await self.exit_with(process, 130)
        self.assertFalse((state / ".active").exists())
        async with self.child(state, local, proxy) as process:
            await self.ready(process, local, proxy)
            self.assertEqual(await self.api("GET", "pair/status", self.admin),
                             (200, {"deviceId": device.id, "connected": False, "commands": []}))
            for auth in ({"token": access}, {"deviceToken": credential}):
                ws, response = await self.exchange(device, auth)
                self.assertTrue(self.assert_node_hello(response) == credential)
                await ws.close()
            process.terminate()
            await self.exit_with(process, 0)

    async def test_busy_local_port_can_be_retried_after_release(self):
        state = self.state_path()
        with reserved_port(listening=True) as (_, local):
            async with self.child(state, local) as process:
                await self.exit_with(process, 1, err=b"LOCAL_STARTUP_OR_IO_ERROR")
        self.assertFalse((state / ".active").exists())
        async with self.child(state, local) as process:
            await self.ready(process, local)
            self.assertEqual((await self.api("GET", "pair/status", self.admin))[0], 200)
            process.terminate()
            await self.exit_with(process, 0)

    async def test_busy_proxy_port_disables_and_closes_first_listener_before_releasing_fence(self):
        state = self.state_path()
        with reserved_port(listening=True) as (blocker, proxy):
            with reserved_port() as (_, local):
                pass
            async with self.child(state, local, proxy, mode="pause-proxy") as failed:
                await self.line(failed, "BEFORE_PROXY")
                self.base = f"http://{LOOPBACK}:{local}"
                with self.subTest(phase="partially started"):
                    self.assertEqual(await self.api("POST", "pair/start", self.admin),
                                     (503, {"error": "BRIDGE_NOT_READY"}))
                await self.resume(failed)
                await self.line(failed, "EXIT 1")
                self.assertIsNone(failed.returncode)
                await self.assert_not_listening(local)
                with self.subTest(phase="fence after drain"):
                    self.assertFalse((state / ".active").exists())
                blocker.close()
                async with self.child(state, local, proxy) as restarted:
                    await self.ready(restarted, local, proxy)
                    restarted.terminate()
                    await self.exit_with(restarted, 0)
                await self.resume(failed)
                await self.exit_with(failed, 1, err=b"LOCAL_STARTUP_OR_IO_ERROR")

    async def test_failure_after_second_socket_started_also_releases_both_listeners(self):
        state, (local, proxy) = self.state_path(), free_ports()
        async with self.child(state, local, proxy, mode="fail-proxy-start") as failed:
            await self.line(failed, "EXIT 1")
            self.assertIsNone(failed.returncode)
            await self.assert_not_listening(local, proxy)
            self.assertFalse((state / ".active").exists())
            async with self.child(state, local, proxy) as restarted:
                await self.ready(restarted, local, proxy)
                restarted.terminate()
                await self.exit_with(restarted, 0)
            await self.resume(failed)
            await self.exit_with(failed, 1, err=b"LOCAL_STARTUP_OR_IO_ERROR")

    async def test_sigint_during_unconfirmed_grant_or_revoke_never_clears_fence(self):
        for mode in ("fail-grant", "fail-revoke"):
            with self.subTest(operation=mode):
                state, (local, proxy) = self.state_path(), free_ports()
                async with self.child(state, local, proxy, mode=mode) as process:
                    await self.ready(process, local, proxy)
                    ws = revoke = None
                    if mode == "fail-grant":
                        device, access = DeviceFixture(), await self.new_access()
                        request_id = await self.request_access_pair(device, access)
                        self.assertEqual((await self.approve(request_id, device.id))[0], 200)
                        ws, challenge = await self.socket()
                        await ws.send_json(device.connect(challenge, {"token": access}))
                    else:
                        device, *_ = await self.enroll_access()
                        revoke = asyncio.create_task(self.api("POST", "pair/revoke", self.admin,
                                                              json={"deviceId": device.id}))
                        self.addAsyncCleanup(self.clean_task, revoke)
                    await self.line(process, "AFTER_REPLACE")
                    self.assertTrue((state / ".active").exists())
                    grant = json.loads((state / "device.json").read_bytes())["grant"]
                    if mode == "fail-grant":
                        self.assertEqual(grant["deviceId"], device.id)
                    else:
                        self.assertIsNone(grant)
                    process.send_signal(signal.SIGINT)
                    await self.resume(process)
                    await self.exit_with(process, 130)
                    if revoke is not None:
                        self.assertEqual(await revoke, (503, {"error": "STATE_UNAVAILABLE"}))
                    else:
                        assert ws is not None
                        response = await ws.receive_json(timeout=2)
                        self.assertIs(response["ok"], False)
                        self.assertEqual(response["error"]["details"]["code"], "STATE_UNAVAILABLE")
                await self.rejected_on_restart(state, local, proxy)

    async def test_second_signal_interrupts_drain_and_keeps_fence(self):
        for first, second in ((signal.SIGINT, signal.SIGINT), (signal.SIGTERM, signal.SIGTERM)):
            with self.subTest(first=first.name, second=second.name):
                state, (local, proxy) = self.state_path(), free_ports()
                async with self.child(state, local, proxy, mode="pause-drain") as process:
                    await self.ready(process, local, proxy)
                    process.send_signal(first)
                    await self.line(process, "DRAINING")
                    self.assertTrue((state / ".active").exists())
                    process.send_signal(second)
                    await self.exit_with(process, 128 + second)
                await self.rejected_on_restart(state, local, proxy)

    async def test_cleanup_exception_is_not_treated_as_a_safe_startup_error(self):
        state, (local, proxy) = self.state_path(), free_ports()
        async with self.child(state, local, proxy, mode="fail-drain") as process:
            await self.ready(process, local, proxy)
            process.terminate()
            await self.exit_with(process, 1, err=b"LOCAL_STARTUP_OR_IO_ERROR")
        await self.rejected_on_restart(state, local, proxy)
