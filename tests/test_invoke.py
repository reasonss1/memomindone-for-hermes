import asyncio
import json

import aiohttp

from tests.test_pairing import DeviceFixture, PairFixture, request


class InvokeFixture(PairFixture):
    async def next_invoke(self, ws):
        frame = await ws.receive_json(timeout=2)
        self.assertEqual((frame["type"], frame["event"]), ("event", "node.invoke.request"))
        invoke = frame["payload"]
        self.assertEqual(set(invoke), {"id", "nodeId", "command", "paramsJSON", "timeoutMs", "idempotencyKey"})
        self.assertEqual(invoke["command"], "memomind.control")
        self.assertEqual(json.loads(invoke["paramsJSON"]), {"op": "QV"})
        self.assertGreater(invoke["timeoutMs"], 0)
        self.assertNotEqual(invoke["idempotencyKey"], invoke["id"])
        return invoke

    async def begin(self, ws):
        call = asyncio.create_task(self.api("POST", "volume", self.reader))
        self.addAsyncCleanup(self.clean_task, call)
        return call, await self.next_invoke(ws)

    @staticmethod
    async def clean_task(task):
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def result(self, ws, invoke, **fields):
        params = {"id": invoke["id"], "nodeId": invoke["nodeId"], "ok": True} | fields
        await ws.send_json(request("node.invoke.result", params, "device-rpc"))
        res = await ws.receive_json(timeout=2)
        self.assertEqual((res["type"], res["id"]), ("res", "device-rpc"))
        return res


class InvokeTests(InvokeFixture):
    async def test_qv_crosses_http_and_websocket_and_normalizes_both_result_encodings(self):
        dev, ws, *_ = await self.enroll()
        previous = None
        for fields, expected in (({"payload": {"volume": 48}}, 48),
                                 ({"payloadJSON": '{"op":"QV","v":0}'}, 0),
                                 ({"payload": {"v": 100}, "payloadJSON": '{"v":100}'}, 100),
                                 ({"payload": {"op": "QV", "result": "Query the volume successful, current volume is: 37."}}, 37)):
            call, invoke = await self.begin(ws)
            self.assertEqual(invoke["nodeId"], dev.id)
            if previous:
                self.assertNotEqual(invoke["id"], previous["id"])
                self.assertNotEqual(invoke["idempotencyKey"], previous["idempotencyKey"])
            previous = invoke
            ack = await self.result(ws, invoke, **fields)
            self.assertEqual(ack["payload"], {"ok": True})
            self.assertEqual(await call, (200, {"volume": expected}))

    async def test_capability_must_be_declared_on_current_authenticated_connection(self):
        dev, ws, _, token = await self.enroll()
        await ws.close()
        ws, res = await self.exchange(dev, {"token": token}, commands=["system.run"])
        self.assertTrue(res["ok"])
        self.assertEqual(await self.api("POST", "volume", self.reader), (403, {"error": "COMMAND_NOT_AVAILABLE"}))
        with self.assertRaises(TimeoutError):
            await ws.receive(timeout=0.05)

    async def test_node_can_neither_operate_nor_send_chat_or_approve_pairing(self):
        dev, ws, *_ = await self.enroll()
        for method in ("node.invoke", "node.event", "chat.send", "agent", "device.pair.approve", "connect"):
            await ws.send_json(request(method, {"nodeId": dev.id, "command": "system.run"}, method))
            msg = await ws.receive_json(timeout=2)
            self.assertEqual((msg["id"], msg["ok"]), (method, False))
            self.assertEqual(msg["error"]["details"]["code"], "METHOD_NOT_ALLOWED")
        self.assertEqual((await self.api("POST", "volume", self.reader, json={"op": "RC", "v": 1}))[0], 400)
        self.assertEqual((await self.api("POST", "volume", self.admin))[0], 401)
        with self.assertRaises(TimeoutError):
            await ws.receive(timeout=0.05)

    async def test_mismatched_target_cannot_resolve_invoke(self):
        _, ws, *_ = await self.enroll()
        call, invoke = await self.begin(ws)
        bad = await self.result(ws, invoke, nodeId=DeviceFixture().id, payload={"volume": 99})
        self.assertFalse(bad["ok"])
        good = await self.result(ws, invoke, payload={"volume": 23})
        self.assertTrue(good["ok"])
        self.assertEqual(await call, (200, {"volume": 23}))

    async def test_completed_result_replay_not_applied_to_another_invoke(self):
        _, ws, *_ = await self.enroll()
        first, old = await self.begin(ws)
        await self.result(ws, old, payload={"volume": 12})
        self.assertEqual(await first, (200, {"volume": 12}))
        second, new = await self.begin(ws)
        res = await self.result(ws, old, payload={"volume": 95})
        self.assertEqual(res["payload"], {"ok": True, "ignored": True})
        await self.result(ws, new, payload={"volume": 42})
        self.assertEqual(await second, (200, {"volume": 42}))

    async def test_disconnect_fails_pending_and_reconnect_does_not_inherit_old_invoke(self):
        dev, ws, _, token = await self.enroll()
        call, old = await self.begin(ws)
        await ws.close()
        self.assertEqual(await call, (503, {"error": "NODE_OFFLINE"}))
        self.assertEqual(await self.api("POST", "volume", self.reader), (503, {"error": "NODE_OFFLINE"}))
        fresh, hello = await self.exchange(dev, {"token": token})
        self.assertTrue(hello["ok"])
        call, new = await self.begin(fresh)
        res = await self.result(fresh, old, payload={"volume": 1})
        self.assertEqual(res["payload"], {"ok": True, "ignored": True})
        await self.result(fresh, new, payload={"volume": 2})
        self.assertEqual(await call, (200, {"volume": 2}))

    async def test_revoke_fails_in_flight_read(self):
        dev, ws, *_ = await self.enroll()
        call, _ = await self.begin(ws)
        status, _ = await self.api("POST", "pair/revoke", self.admin, json={"deviceId": dev.id})
        self.assertEqual(status, 200)
        self.assertEqual(await call, (503, {"error": "NODE_OFFLINE"}))

    async def test_one_inflight_read_and_no_queue(self):
        _, ws, *_ = await self.enroll()
        call, invoke = await self.begin(ws)
        self.assertEqual(await self.api("POST", "volume", self.reader), (409, {"error": "NODE_BUSY"}))
        await self.result(ws, invoke, payload={"v": 17})
        self.assertEqual(await call, (200, {"volume": 17}))

    async def test_only_valid_volume_can_leave_device_boundary_and_errors_are_redacted(self):
        _, ws, *_ = await self.enroll()
        for fields, error in (({"payload": {"volume": True}}, "INVALID_RESULT"),
                              ({"payload": {"volume": 101}}, "INVALID_RESULT"),
                              ({"payload": {"volume": 47, "note": "untrusted text"}}, "INVALID_RESULT"),
                              ({"payload": {"volume": 47}, "payloadJSON": '{"volume":46}'}, "INVALID_RESULT"),
                              ({"payloadJSON": '{"volume":20,"volume":14}'}, "INVALID_RESULT"),
                              ({"payloadJSON": 'bad json'}, "INVALID_RESULT"),
                              ({}, "INVALID_RESULT"),
                              ({"ok": False, "error": {"message": "untrusted diagnostic"}}, "DEVICE_ERROR")):
            call, invoke = await self.begin(ws)
            await self.result(ws, invoke, **fields)
            self.assertEqual(await call, (502, {"error": error}))


class TimeoutTests(InvokeFixture):
    settings_overrides = {"invoke_timeout_ms": 250}

    async def test_timeout_drops_work_and_late_result_without_retry(self):
        _, ws, *_ = await self.enroll()
        call, old = await self.begin(ws)
        self.assertEqual(old["timeoutMs"], 250)
        self.assertEqual(await call, (504, {"error": "DEVICE_TIMEOUT"}))
        late = await self.result(ws, old, payload={"volume": 45})
        self.assertEqual(late["payload"], {"ok": True, "ignored": True})
        call, fresh = await self.begin(ws)
        await self.result(ws, fresh, payload={"volume": 46})
        self.assertEqual(await call, (200, {"volume": 46}))


class ExtraBoundaryTests(PairFixture):
    async def test_idle_local_handshakes_hit_separate_pending_limit(self):
        held = [(await self.socket())[0] for _ in range(2)]
        with self.assertRaises(aiohttp.WSServerHandshakeError) as caught:
            async with self.http.ws_connect(self.base + "/"):
                self.fail("idle handshakes exceeded their separate quota")
        self.assertEqual(caught.exception.status, 503)
        for ws in held:
            await ws.close()
        ws, _ = await self.socket()
        await ws.close()

    async def test_oversize_websocket_frame_does_not_create_pairing(self):
        ws, _ = await self.socket()
        await ws.send_str("x" * (16 * 1024 + 1))
        msg = await ws.receive(timeout=2)
        self.assertEqual((msg.type, msg.data), (aiohttp.WSMsgType.CLOSE, 1009))
        self.assertEqual(await self.api("GET", "pair/pending", self.admin), (200, {"pending": None}))
