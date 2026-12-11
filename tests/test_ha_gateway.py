"""Exercise the HA gateway using a local TLS connection and synthetic readings."""
import asyncio
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from custom_components.philips_easykey import mqtt
from custom_components.philips_easykey.gateway import Gateway, Profile, Reading, read_packet


class HomeAssistantGatewayTest(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        crt, key = [Path(temp.name) / name for name in ("test.crt", "test.key")]
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(crt), "-days", "1",
                        "-subj", "/CN=localhost"], capture_output=True, check=True)
        cls.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_context.load_cert_chain(crt, key)
        cls.client_context = ssl.create_default_context(cafile=str(crt))

    async def asyncSetUp(self):
        self.updates = []
        self.profile = Profile("gateway", "lock", "model", "mac", "user")
        self.gateway = Gateway(self.profile, "127.0.0.1", self.updates.append)
        await self.gateway.start(self.server_context, 0, "127.0.0.1")
        self.port = self.gateway.server.sockets[0].getsockname()[1]
        self.addAsyncCleanup(self.gateway.stop)

    async def connect(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port,
                                                      ssl=self.client_context, server_hostname="localhost")
        self.addCleanup(writer.close)
        body = (mqtt.mqtt_utf8("MQTT") + bytes((4, 0x82, 0, 60))
                + mqtt.mqtt_utf8("wf:gateway") + mqtt.mqtt_utf8("gateway"))
        writer.write(mqtt.mqtt_packet(1, 0, body))
        self.assertEqual(await asyncio.wait_for(read_packet(reader), 2), (2, 0, b"\x00\x00"))
        return reader, writer

    async def send_event(self, peer, func, params, **extra):
        reader, writer = peer
        event = {"func": func, "eventparams": params, "esn": "lock", **extra}
        body = mqtt.mqtt_utf8("/orangeiot/gateway/event") + mqtt.json_payload(event)
        writer.write(mqtt.mqtt_packet(3, 0, body) + mqtt.mqtt_packet(12, 0))
        self.assertEqual(await asyncio.wait_for(read_packet(reader), 2), (13, 0, b""))

    async def test_only_status_query_on_subscription_and_no_replay(self):
        reader, writer = await self.connect()
        sub = mqtt.mqtt_packet(8, 2, b"\x00\x01" + mqtt.mqtt_utf8("/orangeiot/gateway/call") + b"\x00")
        writer.write(sub + sub + mqtt.mqtt_packet(12, 0))
        self.assertEqual((await read_packet(reader))[0], 9)
        kind, flags, body = await read_packet(reader)
        self.assertEqual(kind, 3)
        topic, _, _, payload = mqtt.parse_publish(flags, body)
        self.assertEqual(topic, "/orangeiot/gateway/call")
        self.assertEqual(json.loads(payload)["func"], "queryPartsAttr")
        self.assertEqual((await read_packet(reader))[0], 9)
        self.assertEqual((await read_packet(reader))[0], 13)

    async def test_position_battery_and_unavailability(self):
        peer = await self.connect()
        await self.send_event(peer, "bleAction", {"openStatus": 1, "power": 0})
        self.assertEqual(self.gateway.reading, Reading(True, False, 0))
        await self.send_event(peer, "opeBle", {"eventType": 1, "eventCode": 2})
        self.assertEqual(self.gateway.reading, Reading(True, True, 0))
        await self.send_event(peer, "bleAction", {"partsState": 0})
        self.assertEqual(self.gateway.reading, Reading())
        await self.send_event(peer, "bleAction", {"partsState": 1})
        self.assertEqual(self.gateway.reading, Reading(True))
        await self.send_event(peer, "bleAction", {"openStatus": 7, "power": 101})
        self.assertEqual(self.gateway.reading, Reading(True))
        await self.send_event(peer, "bleAction", {"openStatus": "1", "power": "86"})
        await self.send_event(peer, "opeRecordBle", [])
        await self.send_event(peer, "bleAction", {"openStatus": 2}, esn="other")
        self.assertEqual(self.gateway.reading, Reading(True, False, 86))

    async def test_connection_replacement_and_disconnect(self):
        first = await self.connect()
        await self.send_event(first, "bleAction", {"openStatus": 1, "power": 25})
        second = await self.connect()
        self.assertEqual(self.gateway.reading, Reading(True))
        await self.send_event(second, "bleAction", {"openStatus": 2})
        self.assertEqual(self.gateway.reading, Reading(True, True))
        second[1].write(mqtt.mqtt_packet(14, 0))
        self.assertEqual(await asyncio.wait_for(second[0].read(), 2), b"")
        self.assertEqual(self.gateway.reading, Reading())

    async def test_diagnostics_distinguish_lock_offline_from_session_eof(self):
        with self.assertLogs("custom_components.philips_easykey.gateway", "DEBUG") as logs:
            peer = await self.connect()
            await self.send_event(peer, "bleAction", {"power": "bad-private-value", "partsState": 0})
            self.assertEqual(self.gateway.reading, Reading())
            peer[1].close()
            await peer[1].wait_closed()
            await asyncio.wait_for(asyncio.gather(*self.gateway.connections), 2)

        messages = "\n".join(logs.output)
        self.assertIn("Gateway session accepted", messages)
        self.assertIn("openStatus=absent, power=invalid", messages)
        self.assertIn("lock offline (partsState=0)", messages)
        self.assertIn("gateway stream reached EOF", messages)
        self.assertNotIn("bad-private-value", messages)

    async def test_gateway_information_is_acknowledged_without_updating_lock_state(self):
        reader, writer = await self.connect()
        report = {"msgtype": "event", "func": "gwInf", "esn": "gateway", "msgId": 10}
        body = mqtt.mqtt_utf8("/orangeiot/gateway/event") + mqtt.json_payload(report)
        writer.write(mqtt.mqtt_packet(3, 0, body))

        kind, flags, body = await asyncio.wait_for(read_packet(reader), 2)
        self.assertEqual(kind, 3)
        topic, _, _, payload = mqtt.parse_publish(flags, body)
        self.assertEqual(topic, "/orangeiot/gateway/call")
        response = json.loads(payload)
        self.assertEqual(response["msgtype"], "eventResponse")
        self.assertEqual(response["func"], "gwInf")
        self.assertEqual(response["msgId"], 10)
        self.assertEqual(self.gateway.reading, Reading(True))

    async def test_protected_reports_get_only_the_mqtt_acknowledgement(self):
        reader, writer = await self.connect()
        body = mqtt.mqtt_utf8("/orangeiot/gateway/encreport") + b"\x00\x01opaque"
        writer.write(mqtt.mqtt_packet(3, 2, body) + mqtt.mqtt_packet(12, 0))

        self.assertEqual(await asyncio.wait_for(read_packet(reader), 2), (4, 0, b"\x00\x01"))
        self.assertEqual(await asyncio.wait_for(read_packet(reader), 2), (13, 0, b""))
        self.assertEqual(self.gateway.reading, Reading(True))

    async def test_enrolled_gateway_gets_status_query_after_session_ack(self):
        response = {"msgtype": "encryptevent", "func": "reportRandomCode", "msgId": 18, "result": 1}
        self.gateway.acknowledge_report = lambda _writer, payload: response if payload == "protected" else None
        reader, writer = await self.connect()
        sub = mqtt.mqtt_utf8("/orangeiot/gateway/call") + b"\x00"
        writer.write(mqtt.mqtt_packet(8, 2, b"\x00\x01" + sub) + mqtt.mqtt_packet(12, 0))
        self.assertEqual((await asyncio.wait_for(read_packet(reader), 2))[0], 9)
        self.assertEqual((await asyncio.wait_for(read_packet(reader), 2))[0], 13)

        with patch("custom_components.philips_easykey.gateway.INITIAL_STATUS_DELAY", 0):
            body = mqtt.mqtt_utf8("/orangeiot/gateway/encreport") + b"protected"
            writer.write(mqtt.mqtt_packet(3, 0, body))
            kind, flags, body = await asyncio.wait_for(read_packet(reader), 2)
            self.assertEqual(kind, 3)
            self.assertEqual(json.loads(mqtt.parse_publish(flags, body)[3]), response)
            kind, flags, body = await asyncio.wait_for(read_packet(reader), 2)
            self.assertEqual(kind, 3)
            self.assertEqual(json.loads(mqtt.parse_publish(flags, body)[3])["func"], "queryPartsAttr")
        await self.send_event((reader, writer), "bleAction", {"openStatus": 1, "power": 79})
        self.assertEqual(self.gateway.reading, Reading(True, False, 79))

    async def test_status_query_retries_once_when_the_gateway_returns_201(self):
        reader, writer = await self.connect()
        sub = mqtt.mqtt_utf8("/orangeiot/gateway/call") + b"\x00"
        writer.write(mqtt.mqtt_packet(8, 2, b"\x00\x01" + sub))
        self.assertEqual((await asyncio.wait_for(read_packet(reader), 2))[0], 9)

        async def receive_query():
            kind, flags, body = await asyncio.wait_for(read_packet(reader), 2)
            self.assertEqual(kind, 3)
            query = json.loads(mqtt.parse_publish(flags, body)[3])
            self.assertEqual(query["func"], "queryPartsAttr")
            return query["msgId"]

        def reject(message_id):
            payload = mqtt.json_payload({"func": "queryPartsAttr", "msgId": message_id, "code": 201})
            writer.write(mqtt.mqtt_packet(3, 0, mqtt.mqtt_utf8("/orangeiot/gateway/reply") + payload))

        with patch("custom_components.philips_easykey.gateway.STATUS_RETRY_DELAY", 0):
            reject(await receive_query())
            reject(await receive_query())
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(read_packet(reader), 0.1)

    async def test_control_request_matches_function_and_message(self):
        reader, writer = await self.connect()
        request = self.gateway.status_request()
        task = asyncio.create_task(self.gateway.request(self.gateway.active, request, 2))
        self.addCleanup(task.cancel)
        self.assertEqual((await asyncio.wait_for(read_packet(reader), 2))[0], 3)

        def reply(func, message_id, code):
            body = mqtt.mqtt_utf8("/orangeiot/gateway/reply") + mqtt.json_payload(
                {"func": func, "msgId": message_id, "code": code}
            )
            writer.write(mqtt.mqtt_packet(3, 0, body))

        reply("wrong_function", request["msgId"], 201)
        reply(request["func"], request["msgId"] + 1, 201)
        reply(request["func"], str(request["msgId"]), 200)
        self.assertEqual(await task, 200)
