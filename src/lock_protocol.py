"""MQTT framing, encryption and commands for the local Philips gateway."""

import base64
import hashlib
import json
import os
import random
import struct
import subprocess
import tempfile
import time


GATEWAY_SN = "2T5C244110330"
LOCK_SN = "61A2243910501"
LOCK_MODEL = "B6100"
LOCK_MAC = "C071AA10039E"
DEFAULT_USER_ID = "6839a614949c5e2129e1f118"
CALL_TOPIC = f"/orangeiot/{GATEWAY_SN}/call"
EVENT_TOPIC = f"/orangeiot/{GATEWAY_SN}/event"
REPLY_TOPIC = f"/orangeiot/{GATEWAY_SN}/reply"


def gateway_key_from_private(path):
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    for device in data["data"]["wifiList"]:
        if device.get("deviceType") == "GATEWAY":
            return bytes.fromhex(device["password1"] + device["password2"])
    raise ValueError(f"no GATEWAY password fields found in {path}")


def openssl_aes_128_ecb(data, key, decrypt):
    with tempfile.NamedTemporaryFile(delete=False) as input_file:
        input_file.write(data)
        input_path = input_file.name
    with tempfile.NamedTemporaryFile(delete=False) as output_file:
        output_path = output_file.name

    try:
        command = [
            "openssl",
            "enc",
            "-aes-128-ecb",
            "-nopad",
            "-nosalt",
            "-K",
            key.hex(),
            "-in",
            input_path,
            "-out",
            output_path,
        ]
        if decrypt:
            command.insert(3, "-d")
        subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with open(output_path, "rb") as handle:
            return handle.read()
    finally:
        for path in (input_path, output_path):
            try:
                os.unlink(path)
            except OSError:
                pass


def decrypt_encreport_payload(text, gateway_key):
    if not gateway_key:
        return None
    ciphertext = bytes.fromhex(text)
    plaintext = openssl_aes_128_ecb(ciphertext, gateway_key, decrypt=True).rstrip(b"\x00\t\r\n ")
    return json.loads(plaintext.decode("utf-8"))


def encrypt_set_lock_ble(inner, gateway_key, target_len=None):
    plaintext = json.dumps(inner, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if target_len is None:
        target_len = ((len(plaintext) + 15) // 16) * 16
    if len(plaintext) > target_len:
        raise ValueError(f"setLockBle plaintext grew beyond captured length: {len(plaintext)} > {target_len}")
    plaintext = plaintext + (b"\t" * (target_len - len(plaintext)))
    ciphertext = openssl_aes_128_ecb(plaintext, gateway_key, decrypt=False)
    return base64.b64encode(ciphertext).decode()


def offline_pwd_from_random_code(gateway_sn, random_code, timestamp):
    window = int(timestamp) // 20
    seed = f"{gateway_sn}{random_code}{window}".upper().encode("utf-8")
    digest = hashlib.sha256(seed).digest()
    value = digest[3] << 24 | digest[2] << 16 | digest[1] << 8 | digest[0]
    return f"{value % 1000000:06d}"


def make_query_parts_attr(user_id, timestamp, msg_id):
    return {
        "func": "queryPartsAttr",
        "msgId": msg_id,
        "userId": user_id,
        "wfId": GATEWAY_SN,
        "params": {
            "sn": LOCK_SN,
            "model": LOCK_MODEL,
            "mac": LOCK_MAC,
        },
        "clientId": f"app:{user_id}",
        "timestamp": timestamp,
        "topicName": CALL_TOPIC,
    }


def make_set_lock_ble(user_id, timestamp, msg_id, dooropt, user_number_id, offline_pwd, gateway_key):
    inner = {
        "msgtype": "request",
        "msgId": msg_id,
        "func": "setLockBle",
        "params": {
            "dooropt": dooropt,
            "userNumberId": user_number_id,
            "offlinePwd": offline_pwd,
        },
        "userId": user_id,
        "wfId": GATEWAY_SN,
        "esn": LOCK_SN,
        "timestamp": timestamp,
    }
    return {
        "func": "setLockBle",
        "userId": user_id,
        "msgId": str(msg_id),
        "wfId": GATEWAY_SN,
        "versionType": "",
        "tenant": None,
        "timestamp": timestamp,
        "encrypt": encrypt_set_lock_ble(inner, gateway_key, target_len=240),
        "clientId": f"app:{user_id}",
    }


def read_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def read_remaining_length(conn):
    multiplier = 1
    value = 0
    while True:
        encoded = conn.recv(1)
        if not encoded:
            return None
        byte = encoded[0]
        value += (byte & 127) * multiplier
        if (byte & 128) == 0:
            return value
        multiplier *= 128
        if multiplier > 128 * 128 * 128:
            raise ValueError("malformed MQTT remaining length")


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


def read_mqtt_packet(conn):
    first = conn.recv(1)
    if not first:
        return None
    packet_type = first[0] >> 4
    flags = first[0] & 0x0F
    remaining = read_remaining_length(conn)
    if remaining is None:
        return None
    return packet_type, flags, read_exact(conn, remaining)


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


def send_packet(conn, send_lock, packet):
    with send_lock:
        conn.sendall(packet)


def publish(conn, send_lock, topic, payload, qos=0, packet_id=1):
    body = mqtt_utf8(topic)
    flags = 0
    if qos == 1:
        flags = 0x2
        body += struct.pack("!H", packet_id)
    body += payload
    send_packet(conn, send_lock, mqtt_packet(3, flags, body))


def json_payload(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_json_payload(text):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def make_event_response(event):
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
        response["returnData"] = [{"_id": "local-replay", "wifiSN": LOCK_SN}]
    elif func in {"recordCheck", "partsRecordCheck"}:
        response["returnData"] = {
            "lastRecord": str(int(time.time())),
            "timevalue": str(int(time.time())),
        }
        if event.get("esn"):
            response["esn"] = event["esn"]

    return response


def make_report_random_code(event=None):
    return {
        "msgtype": "encryptevent",
        "func": "reportRandomCode",
        "msgId": event.get("msgId") if event else random.randint(1, 999999999),
        "timestamp": str(int(time.time())),
        "result": 1,
        "eventparams": {},
    }
