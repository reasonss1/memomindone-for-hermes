"""Run the real CLI in a test child, with a private state path and optional fault gates."""

import asyncio
import errno
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from memomind_bridge import __main__ as cli
from memomind_bridge import server


async def wait_for_parent():
    loop = asyncio.get_running_loop()
    ready = asyncio.Event()
    loop.add_reader(sys.stdin.fileno(), ready.set)
    try:
        await ready.wait()
    finally:
        loop.remove_reader(sys.stdin.fileno())
    sys.stdin.readline()


def pause_second_listener(proxy_port):
    original = server.listen

    @asynccontextmanager
    async def listen(app, port):
        if port == proxy_port:
            print("BEFORE_PROXY", flush=True)
            await wait_for_parent()
        async with original(app, port) as bound:
            yield bound

    server.listen = listen


def fail_second_start():
    original = server.web.SockSite.start
    starts = 0

    async def start(self):
        nonlocal starts
        await original(self)
        starts += 1
        if starts == 2:
            raise OSError(errno.EIO, "injected failure after second socket started")

    server.web.SockSite.start = start


def fail_state_sync(write_number):
    replace, fsync = os.replace, os.fsync
    writes, sync_fd = 0, None

    def track_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        nonlocal writes, sync_fd
        replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        if dst == "device.json":
            writes += 1
            if writes == write_number:
                sync_fd = dst_dir_fd

    def fail_sync(fd):
        nonlocal sync_fd
        if fd == sync_fd:
            sync_fd = None
            print("AFTER_REPLACE", flush=True)
            sys.stdin.readline()  # Hold the actual state write until the parent queues SIGINT.
            raise OSError(errno.EIO, "injected directory fsync failure")
        fsync(fd)

    os.replace, os.fsync = track_replace, fail_sync


def instrument_shutdown(mode):
    original = server.Bridge.shutdown
    first = True

    async def shutdown(self, _app):
        nonlocal first
        await original(self, _app)
        if not first:
            return
        first = False
        if mode == "pause-drain":
            print("DRAINING", flush=True)
            await asyncio.Event().wait()
        else:
            # Even an exception with the same errno as a bind failure is unsafe here.
            raise OSError(errno.EADDRINUSE, "injected cleanup failure")

    server.Bridge.shutdown = shutdown


def main():
    state, mode, *args = sys.argv[1:]
    cli.STATE_DIR = Path(state)
    if mode == "pause-proxy":
        pause_second_listener(int(args[-1]))
    elif mode == "fail-proxy-start":
        fail_second_start()
    elif mode in {"fail-grant", "fail-revoke"}:
        fail_state_sync(1 if mode == "fail-grant" else 2)
    elif mode in {"pause-drain", "fail-drain"}:
        instrument_shutdown(mode)
    result = cli.main(args)
    if mode in {"pause-proxy", "fail-proxy-start"}:
        print(f"EXIT {result}", flush=True)
        sys.stdin.readline()  # Let the parent inspect cleanup before the OS reaps the child.
    return result


if __name__ == "__main__":
    sys.exit(main())
