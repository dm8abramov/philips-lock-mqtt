"""Shared MQTT packet helpers and read-only Philips messages."""


import json
import struct
import time


def encode_remaining_length(value):
    encoded = bytearray()
    while True:
        byte = value % 128
        value //= 128
        if value > 0:
            byte |= 128
        encoded.append(byte)
        if value == 0:
            return bytes(encoded)


def mqtt_utf8(value):
    encoded = value.encode("utf-8")
    return struct.pack("!H", len(encoded)) + encoded


def parse_mqtt_utf8(buf, offset):
    if offset + 2 > len(buf):
        return None, offset
    size = struct.unpack("!H", buf[offset : offset + 2])[0]
    offset += 2
    return buf[offset : offset + size].decode("utf-8", errors="replace"), offset + size


def mqtt_packet(packet_type, flags, payload=b""):
    return bytes([(packet_type << 4) | flags]) + encode_remaining_length(len(payload)) + payload


def parse_connect(payload):
    offset = 0
    protocol, offset = parse_mqtt_utf8(payload, offset)
    level = payload[offset]
    flags = payload[offset + 1]
    keepalive = struct.unpack("!H", payload[offset + 2 : offset + 4])[0]
    offset += 4
    client_id, offset = parse_mqtt_utf8(payload, offset)
    username = None
    if flags & 0x80:
        username, offset = parse_mqtt_utf8(payload, offset)
    return protocol, level, keepalive, client_id, username


def parse_subscribe(payload):
    packet_id = struct.unpack("!H", payload[:2])[0]
    offset = 2
    topics = []
    while offset < len(payload):
        topic, offset = parse_mqtt_utf8(payload, offset)
        qos = payload[offset]
        offset += 1
        topics.append((topic, qos))
    return packet_id, topics


def parse_publish(flags, payload):
    topic, offset = parse_mqtt_utf8(payload, 0)
    qos = (flags >> 1) & 0x03
    packet_id = None
    if qos:
        packet_id = struct.unpack("!H", payload[offset : offset + 2])[0]
        offset += 2
    body = payload[offset:]
    text = body.decode("utf-8", errors="replace").rstrip("\x00")
    return topic, qos, packet_id, text


def json_payload(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_json_payload(text):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def make_query_parts_attr(user_id, timestamp, msg_id, gateway_sn, lock_sn, model, mac):
    return {
        "func": "queryPartsAttr",
        "msgId": msg_id,
        "userId": user_id,
        "wfId": gateway_sn,
        "params": {
            "sn": lock_sn,
            "model": model,
            "mac": mac,
        },
        "clientId": f"app:{user_id}",
        "timestamp": timestamp,
        "topicName": f"/orangeiot/{gateway_sn}/call",
    }


def make_event_response(event, lock_sn):
    response = {
        "msgtype": "eventResponse",
        "func": event.get("func"),
        "msgId": event.get("msgId"),
        "eventtype": event.get("eventtype"),
        "time": str(int(time.time())),
        "result": 1,
    }

    func = event.get("func")
    if func == "checkParts":
        response["timestamp"] = response.pop("time")
        response["returnData"] = [{"_id": "local-replay", "wifiSN": lock_sn}]
    elif func in {"recordCheck", "partsRecordCheck"}:
        response["returnData"] = {
            "lastRecord": str(int(time.time())),
            "timevalue": str(int(time.time())),
        }
        if event.get("esn"):
            response["esn"] = event["esn"]

    return response
