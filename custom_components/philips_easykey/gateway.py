"""Receive live readings from one local DDL205 gateway over MQTT/TLS."""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import json
from pathlib import Path
import secrets
import ssl
import struct
import time

from . import mqtt
from .telemetry import Activity, Telemetry


@dataclass(frozen=True)
class Profile:
    gateway_sn: str
    lock_sn: str
    model: str
    mac: str
    user_id: str


def load_connection(directory):
    """Load the TLS identity and identifiers for the read-only status query."""
    directory = Path(directory)
    with (directory / "device.json").open() as file:
        profile = Profile(**json.load(file))
    if not all(isinstance(value, str) and value for value in vars(profile).values()):
        raise ValueError("Invalid Philips device profile")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "mqtt.crt", directory / "mqtt.key")
    return profile, context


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
    def __init__(self, profile: Profile, address: str, on_update: Callable[[Reading], None]):
        self.profile = profile
        self.address = address
        self.on_update = on_update
        self.topic = f"/orangeiot/{profile.gateway_sn}"
        self.reading = Reading()
        self.server = None
        self.active = None
        self.connections = {}
        self.stopping = False

    async def start(self, context, port, host="0.0.0.0"):
        self.server = await asyncio.start_server(
            self.handle, host, port, ssl=context, ssl_handshake_timeout=10,
            ssl_shutdown_timeout=2,
        )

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

    def query(self, writer):
        p = self.profile
        self.publish(writer, mqtt.make_query_parts_attr(
            p.user_id, str(int(time.time())), secrets.randbelow(1000000000),
            p.gateway_sn, p.lock_sn, p.model, p.mac,
        ))

    def receive(self, writer, telemetry, flags, body):
        topic, qos, packet_id, payload = mqtt.parse_publish(flags, body)
        if qos == 1:
            writer.write(mqtt.mqtt_packet(4, 0, struct.pack("!H", packet_id)))
        elif qos != 0:
            raise ValueError("Unsupported MQTT QoS")
        if topic != self.topic + "/event":
            return
        data = mqtt.parse_json_payload(payload)
        if not isinstance(data, dict) or data.get("esn") not in (None, self.profile.lock_sn):
            return
        func = data.get("func")
        if not isinstance(func, str):
            return
        if func in ("bleAction", "opeBle"):
            telemetry.receive(data)
            status = telemetry.status
            if number(status.get("partsState")) == 0:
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
                self.active.close()
            self.active = writer
            self.update(Reading(True))
            telemetry = Telemetry(Activity())
            writer.write(mqtt.mqtt_packet(2, 0, b"\x00\x00"))
            queried = False
            while self.active is writer and not self.stopping:
                await writer.drain()
                kind, flags, body = await asyncio.wait_for(read_packet(reader), max(90, keepalive * 1.5))
                if self.active is not writer or self.stopping:
                    break
                if kind == 3:
                    self.receive(writer, telemetry, flags, body)
                elif kind == 8 and flags == 2:
                    packet_id, topics = mqtt.parse_subscribe(body)
                    reply = struct.pack("!H", packet_id) + bytes(min(qos, 1) for _, qos in topics)
                    writer.write(mqtt.mqtt_packet(9, 0, reply))
                    if not queried and any(topic == self.topic + "/call" for topic, _ in topics):
                        self.query(writer)
                        queried = True
                elif kind == 12:
                    writer.write(mqtt.mqtt_packet(13, 0))
                elif kind == 14:
                    break
        except (OSError, EOFError, TimeoutError, ValueError, IndexError, struct.error):
            pass
        finally:
            if self.active is writer:
                self.active = None
                self.update(Reading())
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            finally:
                self.connections.pop(task, None)
