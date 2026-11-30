import asyncio
import importlib.util
import secrets
import sys
import tempfile
import unittest

from aiohttp import web

from memomind_bridge.server import listen
from tests.test_invoke import InvokeFixture


class ClientTests(InvokeFixture):
    async def cli(self, *args, env=None, text=None):
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-B", "-m", "memomind_bridge", *args,
            env=env or {}, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(process.communicate(text), 5)
            return process.returncode, out.decode(), err.decode()
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()

    async def test_volume_cli_uses_only_read_bearer(self):
        _, ws, *_ = await self.enroll()
        call = asyncio.create_task(self.cli("--port", str(self.port), "volume",
                                            env={"MEMOMIND_READ_TOKEN": self.reader}))
        self.addAsyncCleanup(self.clean_task, call)
        invoke = await self.next_invoke(ws)
        await self.result(ws, invoke, payload={"v": 24})
        self.assertEqual(await call, (0, '{"volume":24}\n', ""))

    async def test_pair_code_is_not_returned_to_captured_cli_streams(self):
        status, out, err = await self.cli("--port", str(self.port), "pair-start",
                                          env={"MEMOMIND_ADMIN_TOKEN": self.admin})
        self.assertEqual((status, out, err), (1, "", "INTERACTIVE_TTY_REQUIRED\n"))

    async def test_access_registration_cannot_take_a_token_from_pipe_or_argv(self):
        actual = await self.cli("--port", str(self.port), "pair-access", text=secrets.token_urlsafe(32).encode(),
                                env={"MEMOMIND_ADMIN_TOKEN": self.admin})
        self.assertEqual(actual, (1, "", "INTERACTIVE_TTY_REQUIRED\n"))

    async def test_cli_rejects_nonlocal_bind_and_missing_secrets(self):
        with tempfile.TemporaryDirectory() as private_config:
            status, out, err = await self.cli("serve", env={"XDG_CONFIG_HOME": private_config})
        self.assertEqual((status, out, err), (1, "", "LOCAL_SECRETS_REQUIRED\n"))
        status, _, _ = await self.cli("--host", "0.0.0.0", "serve")
        self.assertEqual(status, 2)

    async def test_reader_entrypoints_refuse_an_inherited_admin_token(self):
        for action in ("volume", "mcp"):
            actual = await self.cli("--port", str(self.port), action, env={
                "MEMOMIND_READ_TOKEN": self.reader, "MEMOMIND_ADMIN_TOKEN": self.admin,
            })
            self.assertEqual(actual, (1, "", "ADMIN_SECRET_IN_READER_ENV\n"))

    async def test_local_hermes_chat_http_contract_and_redirect_refusal(self):
        key = secrets.token_urlsafe(32)
        observed = []

        async def completions(req):
            body = await req.json()
            observed.append((req.headers.get("Authorization") == f"Bearer {key}", body))
            if len(observed) == 2:
                raise web.HTTPTemporaryRedirect("/do-not-call")
            return web.json_response({"choices": [{"finish_reason": "stop", "message": {"content": "你好"}}]})

        async def forbidden(_req):
            observed.append("redirect followed")
            return web.Response()

        app = web.Application()
        app.router.add_post("/v1/chat/completions", completions)
        app.router.add_post("/do-not-call", forbidden)
        port = await self.enterAsyncContext(listen(app, 0))
        opts = ("chat", "--hermes-port", str(port))
        env = {"MEMOMIND_HERMES_KEY": key, "HTTP_PROXY": "http://127.0.0.1:1"}
        self.assertEqual(await self.cli(*opts, env=env, text="你好".encode()), (0, "你好\n", ""))
        self.assertEqual(observed, [(True, {"model": "hermes-agent", "messages": [{"role": "user", "content": "你好"}],
                                            "stream": False})])
        self.assertEqual(await self.cli(*opts, env=env, text=b"second"), (1, "", "HERMES_HTTP_ERROR\n"))
        self.assertEqual(len(observed), 2)

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "install requirements-mcp.txt to exercise stdio")
    async def test_mcp_stdio_discovers_only_qv_and_calls_the_live_ws_node(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        _, ws, *_ = await self.enroll()
        params = StdioServerParameters(command=sys.executable,
                                      args=["-B", "-m", "memomind_bridge", "--port", str(self.port), "mcp"],
                                      env={"MEMOMIND_READ_TOKEN": self.reader})
        async with asyncio.timeout(8):
            async with stdio_client(params) as (rx, tx), ClientSession(rx, tx) as mcp:
                await mcp.initialize()
                self.assertEqual([t.name for t in (await mcp.list_tools()).tools], ["query_volume"])
                call = asyncio.create_task(mcp.call_tool("query_volume", {}))
                self.addAsyncCleanup(self.clean_task, call)
                invoke = await self.next_invoke(ws)
                await self.result(ws, invoke, payload={"volume": 31})
                answer = await call
                self.assertFalse(answer.isError)
                self.assertEqual(answer.structuredContent, {"volume": 31})
