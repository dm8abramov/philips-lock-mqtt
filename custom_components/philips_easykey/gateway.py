"""Receive live readings from one local DDL205 gateway over MQTT/TLS."""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, auto
import json
import logging
from pathlib import Path
import secrets
import ssl
import struct
import time

from . import mqtt
from .telemetry import Activity, Telemetry


_LOGGER = logging.getLogger(__name__)
STATUS_RETRY_DELAY = 18
INITIAL_STATUS_DELAY = 20


class PacketEvent(Enum):
    SESSION_READY = auto()
    QUERY_REJECTED = auto()


@dataclass(frozen=True)
class Profile:
    gateway_sn: str
    lock_sn: str
    model: str
    mac: str
    user_id: str


def load_profile(directory):
    """Load the lock and gateway identifiers."""
    with (Path(directory) / "device.json").open() as file:
        profile = Profile(**json.load(file))
    if not all(isinstance(value, str) and value for value in vars(profile).values()):
        raise ValueError("Invalid Philips device profile")
    return profile


def load_connection(directory):
    """Load the TLS identity and identifiers for the read-only status query."""
    directory = Path(directory)
    return load_profile(directory), load_tls(directory)


def load_tls(directory):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "mqtt.crt", directory / "mqtt.key")
    return context


@dataclass(frozen=True)
class Reading:
    available: bool = False
    unlocked: bool | None = None
    battery: int | None = None


def number(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 3:
        return int(value)
    return None


def field_status(params, key, valid_values):
    if key not in params:
        return "absent"
    return "valid" if number(params[key]) in valid_values else "invalid"


async def read_packet(reader):
    first = (await reader.readexactly(1))[0]
    size = 0
    for shift in (0, 7, 14, 21):
        digit = (await reader.readexactly(1))[0]
        size |= (digit & 127) << shift
        if size > 256 * 1024:
            raise ValueError("Oversized MQTT packet")
        if not digit & 128:
            return first >> 4, first & 15, await reader.readexactly(size)
    raise ValueError("Invalid MQTT packet length")


class Gateway:
    def __init__(
        self, profile: Profile, address: str, on_update: Callable[[Reading], None], *,
        acknowledge_report: Callable[[asyncio.StreamWriter, str], dict | None] | None = None,
    ):
        self.profile = profile
        self.address = address
        self.on_update = on_update
        self.acknowledge_report = acknowledge_report
        self.topic = f"/orangeiot/{profile.gateway_sn}"
        self.reading = Reading()
        self.server = None
        self.active = None
        self.connections = {}
        self.pending = {}
        self.stopping = False

    @property
    def lock_sn(self):
        return self.profile.lock_sn

    async def start(self, context, port, host="0.0.0.0"):
        self.server = await asyncio.start_server(
            self.handle, host, port, ssl=context, ssl_handshake_timeout=10,
            ssl_shutdown_timeout=2,
        )
        _LOGGER.info("Philips telemetry listener started")

    def update(self, reading):
        if self.reading != reading:
            self.reading = reading
            self.on_update(reading)

    async def stop(self):
        self.stopping = True
        if self.server is not None:
            self.server.close()
        tasks = list(self.connections.items())
        for task, writer in tasks:
            writer.close()
            task.cancel()
        if tasks:
            await asyncio.gather(*(task for task, _ in tasks), return_exceptions=True)
        if self.server is not None:
            await self.server.wait_closed()

    def publish(self, writer, message):
        body = mqtt.mqtt_utf8(self.topic + "/call") + mqtt.json_payload(message)
        writer.write(mqtt.mqtt_packet(3, 0, body))

    def status_request(self):
        p = self.profile
        return mqtt.make_query_parts_attr(
            p.user_id, str(int(time.time())), secrets.randbelow(1000000000),
            p.gateway_sn, p.lock_sn, p.model, p.mac,
        )

    def query(self, writer):
        message = self.status_request()
        self.publish(writer, message)
        return message["msgId"]

    async def request(self, writer, message, timeout):
        if self.active is not writer or writer.is_closing() or self.stopping:
            raise ConnectionError
        identity = (writer, message["func"], str(message["msgId"]))
        if identity in self.pending:
            raise ConnectionError
        response = asyncio.get_running_loop().create_future()
        self.pending[identity] = response
        try:
            async with asyncio.timeout(timeout):
                self.publish(writer, message)
                await writer.drain()
                code = await response
            if code is None:
                raise ConnectionError
            return code
        finally:
            self.pending.pop(identity, None)

    def receive(self, writer, telemetry, flags, body, status_query_id=None):
        topic, qos, packet_id, payload = mqtt.parse_publish(flags, body)
        if qos == 1:
            writer.write(mqtt.mqtt_packet(4, 0, struct.pack("!H", packet_id)))
        elif qos != 0:
            raise ValueError("Unsupported MQTT QoS")
        if topic == self.topic + "/encreport":
            if self.acknowledge_report is not None:
                response = self.acknowledge_report(writer, payload)
                if response is not None:
                    self.publish(writer, response)
                    _LOGGER.debug("Acknowledged protected gateway session report")
                    return PacketEvent.SESSION_READY
            _LOGGER.debug("Ignored unhandled protected gateway report")
            return
        if topic == self.topic + "/reply":
            reply = mqtt.parse_json_payload(payload)
            if isinstance(reply, dict) and isinstance(reply.get("func"), str):
                response = self.pending.get((writer, reply["func"], str(reply.get("msgId"))))
                if response is not None and not response.done():
                    response.set_result(number(reply.get("code")) or 0)
            if (
                status_query_id is not None
                and isinstance(reply, dict)
                and reply.get("func") == "queryPartsAttr"
                and str(reply.get("msgId")) == str(status_query_id)
            ):
                code = number(reply.get("code"))
                _LOGGER.debug("Gateway replied to the status query (code=%s)", code)
                if code == 201:
                    return PacketEvent.QUERY_REJECTED
            return
        if topic != self.topic + "/event":
            return
        data = mqtt.parse_json_payload(payload)
        if not isinstance(data, dict):
            _LOGGER.debug("Ignored event with invalid JSON object")
            return
        func = data.get("func")
        if not isinstance(func, str):
            return
        device = data.get("esn")
        gateway_report = func == "gwInf" and device == self.profile.gateway_sn
        if device not in (None, self.profile.lock_sn) and not gateway_report:
            _LOGGER.debug("Ignored event for a different device")
            return
        if func in ("bleAction", "opeBle"):
            params = data.get("eventparams")
            fields = params if isinstance(params, dict) else {}
            _LOGGER.debug(
                "Lock event %s: openStatus=%s, power=%s",
                func, field_status(fields, "openStatus", (1, 2)),
                field_status(fields, "power", range(101)),
            )
            telemetry.receive(data)
            status = telemetry.status
            if number(status.get("partsState")) == 0:
                if self.reading.available:
                    _LOGGER.info("Sensors unavailable: gateway reported lock offline (partsState=0)")
                status.pop("openStatus", None)
                status.pop("power", None)
                self.update(Reading())
            else:
                position = {1: False, 2: True}.get(number(status.get("openStatus")))
                battery = number(status.get("power"))
                self.update(Reading(True, position, battery if battery is not None and 0 <= battery <= 100 else None))
        if data.get("msgtype") == "event":
            self.publish(writer, mqtt.make_event_response(data, self.profile.lock_sn))

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.connections[task] = writer
        end_reason = "session ended"
        status_query_id = None
        subscribed = False
        session_ready = self.acknowledge_report is None
        initial_query = None
        retry = None

        def query_if_readings_missing(message):
            nonlocal status_query_id
            if self.active is writer and not writer.is_closing() and (
                self.reading.unlocked is None or self.reading.battery is None
            ):
                status_query_id = self.query(writer)
                _LOGGER.debug(message)

        try:
            peer = writer.get_extra_info("peername")
            if self.stopping or not peer or peer[0] != self.address:
                return
            kind, flags, body = await asyncio.wait_for(read_packet(reader), 15)
            if (kind, flags) != (1, 0):
                return
            name, level, keepalive, client, username = mqtt.parse_connect(body)
            serial = self.profile.gateway_sn
            if (name, level, client, username) != ("MQTT", 4, f"wf:{serial}", serial):
                return
            if self.active is not None:
                _LOGGER.debug("Replacing existing gateway session")
                self.active.close()
            self.active = writer
            _LOGGER.info("Gateway session accepted; waiting for lock readings")
            self.update(Reading(True))
            telemetry = Telemetry(Activity())
            writer.write(mqtt.mqtt_packet(2, 0, b"\x00\x00"))
            while self.active is writer and not self.stopping:
                await writer.drain()
                kind, flags, body = await asyncio.wait_for(read_packet(reader), max(90, keepalive * 1.5))
                if self.active is not writer or self.stopping:
                    break
                if kind == 3:
                    result = self.receive(writer, telemetry, flags, body, status_query_id)
                    if result is PacketEvent.SESSION_READY:
                        session_ready = True
                    elif result is PacketEvent.QUERY_REJECTED and retry is None:
                        retry = asyncio.get_running_loop().call_later(
                            STATUS_RETRY_DELAY, query_if_readings_missing, "Retried the read-only status query"
                        )
                elif kind == 8 and flags == 2:
                    packet_id, topics = mqtt.parse_subscribe(body)
                    reply = struct.pack("!H", packet_id) + bytes(min(qos, 1) for _, qos in topics)
                    writer.write(mqtt.mqtt_packet(9, 0, reply))
                    subscribed = subscribed or any(topic == self.topic + "/call" for topic, _ in topics)
                elif kind == 12:
                    writer.write(mqtt.mqtt_packet(13, 0))
                elif kind == 14:
                    end_reason = "gateway sent MQTT DISCONNECT"
                    break
                if subscribed and session_ready and status_query_id is None and initial_query is None:
                    if self.acknowledge_report is None:
                        status_query_id = self.query(writer)
                        _LOGGER.debug("Queued read-only lock status query")
                    else:
                        initial_query = asyncio.get_running_loop().call_later(
                            INITIAL_STATUS_DELAY, query_if_readings_missing, "Queued read-only lock status query"
                        )
        except TimeoutError:
            end_reason = "timed out waiting for a gateway packet"
        except EOFError:
            end_reason = "gateway stream reached EOF"
        except (OSError, ValueError, IndexError, struct.error) as exc:
            end_reason = f"connection or packet error ({type(exc).__name__})"
        finally:
            for identity, response in tuple(self.pending.items()):
                if identity[0] is writer and not response.done():
                    response.set_result(None)
            if initial_query is not None:
                initial_query.cancel()
            if retry is not None:
                retry.cancel()
            if self.active is writer:
                _LOGGER.info("Gateway session closed: %s", "integration stopping" if self.stopping else end_reason)
                self.active = None
                self.update(Reading())
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            finally:
                self.connections.pop(task, None)
