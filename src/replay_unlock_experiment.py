#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import random
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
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


def now():
    return time.strftime("%H:%M:%S")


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


def make_replay_payloads(gateway_key, random_code, user_id, dooropt, user_number_id):
    if not gateway_key:
        raise ValueError("gateway key is required to generate setLockBle")
    if not random_code:
        raise ValueError("current reportRandomCode.randomCode is required to generate offlinePwd")

    timestamp = str(int(time.time()))
    query_msg_id = random.randint(100000000, 1999999999)
    command_msg_id = random.randint(100000000, 1999999999)
    offline_pwd = offline_pwd_from_random_code(GATEWAY_SN, random_code, timestamp)
    query = make_query_parts_attr(user_id, timestamp, query_msg_id)
    command = make_set_lock_ble(
        user_id,
        timestamp,
        command_msg_id,
        dooropt,
        user_number_id,
        offline_pwd,
        gateway_key,
    )
    summary = (
        f"inner msgId={command_msg_id} timestamp={timestamp} "
        f"dooropt={dooropt} userNumberId={user_number_id} offlinePwd=len=6"
    )
    return query, command, summary


def send_generated_commands(
    conn,
    delay,
    skip_query,
    wait_for_query_reply,
    query_ok_seen,
    command_reply_seen,
    unlock_event_seen,
    wait_startup_complete,
    startup_complete_seen,
    send_lock,
    gateway_key,
    replay_state,
    user_id,
    dooropt,
    user_number_id,
):
    time.sleep(delay)
    if wait_startup_complete:
        if startup_complete_seen.wait(timeout=45):
            print(f"[{now()}] observed startup keyListBle c; starting replay", flush=True)
        else:
            print(f"[{now()}] startup completion timeout; starting replay anyway", flush=True)

    random_code = replay_state.get("random_code") if replay_state else None
    try:
        query, command, inner_summary = make_replay_payloads(
            gateway_key,
            random_code,
            user_id,
            dooropt,
            user_number_id,
        )
    except ValueError as exc:
        print(f"[{now()}] cannot generate replay command: {exc}", flush=True)
        return
    print(f"[{now()}] generated fresh offlinePwd from current randomCode", flush=True)

    if not skip_query:
        print(
            f"[{now()}] replay -> gateway queryPartsAttr msgId={query['msgId']} timestamp={query['timestamp']}",
            flush=True,
        )
        publish(conn, send_lock, CALL_TOPIC, json_payload(query))
        if wait_for_query_reply:
            if query_ok_seen.wait(timeout=8):
                print(f"[{now()}] observed queryPartsAttr code=200; sending command", flush=True)
            else:
                print(f"[{now()}] queryPartsAttr code=200 timeout; sending command anyway", flush=True)
        else:
            time.sleep(1.0)
    print(
        f"[{now()}] replay -> gateway setLockBle encrypted "
        f"outer msgId={command['msgId']} timestamp={command['timestamp']} {inner_summary}",
        flush=True,
    )
    publish(conn, send_lock, CALL_TOPIC, json_payload(command))
    if command_reply_seen.wait(timeout=12):
        if unlock_event_seen.wait(timeout=8):
            print(f"[{now()}] observed unlock event after setLockBle", flush=True)
        else:
            print(f"[{now()}] setLockBle reply seen, but unlock event timeout", flush=True)
    else:
        print(f"[{now()}] setLockBle reply timeout; gateway stayed silent after replay", flush=True)


def handle_client(raw_conn, addr, context, args):
    print(f"[{now()}] tcp accepted from {addr[0]}:{addr[1]}", flush=True)
    conn = context.wrap_socket(raw_conn, server_side=True)
    print(f"[{now()}] tls ok cipher={conn.cipher()} version={conn.version()}", flush=True)
    replay_started = False
    query_ok_seen = threading.Event()
    command_reply_seen = threading.Event()
    unlock_event_seen = threading.Event()
    startup_complete_seen = threading.Event()
    random_code_sent = False
    replay_state = {"random_code": None}
    send_lock = threading.Lock()

    while True:
        packet = read_mqtt_packet(conn)
        if packet is None:
            print(f"[{now()}] connection closed", flush=True)
            return

        packet_type, flags, payload = packet
        if packet_type == 1:
            protocol, level, keepalive, client_id, username = parse_connect(payload)
            print(
                f"[{now()}] gateway CONNECT protocol={protocol} level={level} "
                f"client_id={client_id} username={username} keepalive={keepalive}",
                flush=True,
            )
            send_packet(conn, send_lock, b"\x20\x02\x00\x00")
        elif packet_type == 8:
            packet_id, topics = parse_subscribe(payload)
            print(f"[{now()}] gateway SUBSCRIBE id={packet_id} topics={topics}", flush=True)
            granted = bytes([qos for _topic, qos in topics])
            send_packet(conn, send_lock, mqtt_packet(9, 0, struct.pack("!H", packet_id) + granted))
            if not replay_started and any(topic == CALL_TOPIC for topic, _qos in topics):
                replay_started = True
                threading.Thread(
                    target=send_generated_commands,
                    args=(
                        conn,
                        args.delay,
                        args.skip_query,
                        args.wait_query_reply,
                        query_ok_seen,
                        command_reply_seen,
                        unlock_event_seen,
                        args.wait_startup_complete,
                        startup_complete_seen,
                        send_lock,
                        args.gateway_key,
                        replay_state,
                        args.user_id,
                        args.dooropt,
                        args.user_number_id,
                    ),
                    daemon=True,
                ).start()
        elif packet_type == 3:
            topic, qos, packet_id, text = parse_publish(flags, payload)
            print(f"[{now()}] gateway PUBLISH topic={topic} qos={qos} id={packet_id} payload={text}", flush=True)
            data = parse_json_payload(text)
            if qos == 1 and packet_id is not None:
                send_packet(conn, send_lock, mqtt_packet(4, 0, struct.pack("!H", packet_id)))
            if args.respond_random_code and topic.endswith("/encreport") and not random_code_sent:
                random_code_sent = True
                encreport = None
                try:
                    encreport = decrypt_encreport_payload(text, args.gateway_key)
                except Exception as exc:
                    print(f"[{now()}] encreport decrypt failed: {exc}", flush=True)
                if encreport:
                    eventparams = encreport.get("eventparams")
                    random_code = eventparams.get("randomCode") if isinstance(eventparams, dict) else None
                    if isinstance(random_code, str):
                        replay_state["random_code"] = random_code
                    random_code_summary = f"len={len(random_code)}" if isinstance(random_code, str) else None
                    print(
                        f"[{now()}] encreport decrypted func={encreport.get('func')} "
                        f"msgId={encreport.get('msgId')} timestamp={encreport.get('timestamp')} "
                        f"randomCode={random_code_summary}",
                        flush=True,
                    )
                response = make_report_random_code(encreport)
                print(
                    f"[{now()}] replay -> gateway reportRandomCode msgId={response['msgId']} "
                    f"timestamp={response['timestamp']}",
                    flush=True,
                )
                publish(conn, send_lock, CALL_TOPIC, json_payload(response))
            if data and topic == REPLY_TOPIC and data.get("func") == "queryPartsAttr":
                code = data.get("code")
                print(f"[{now()}] queryPartsAttr reply code={code}", flush=True)
                if code == 200:
                    query_ok_seen.set()
            if data and topic == REPLY_TOPIC and data.get("func") == "setLockBle":
                print(
                    f"[{now()}] setLockBle reply code={data.get('code')} "
                    f"params={data.get('params')}",
                    flush=True,
                )
                command_reply_seen.set()
            if data and topic == EVENT_TOPIC and data.get("func") == "opeBle":
                print(
                    f"[{now()}] opeBle event params={data.get('eventparams')}",
                    flush=True,
                )
                eventparams = data.get("eventparams")
                if isinstance(eventparams, dict) and eventparams.get("eventCode") == 2:
                    unlock_event_seen.set()
            startup_complete = (
                data
                and topic == EVENT_TOPIC
                and data.get("func") == "keyListBle"
                and isinstance(data.get("eventparams"), dict)
                and "c" in data["eventparams"]
            )
            if args.respond_events and data and topic == EVENT_TOPIC and data.get("msgtype") == "event":
                response = make_event_response(data)
                print(
                    f"[{now()}] replay -> gateway eventResponse func={response.get('func')} "
                    f"msgId={response.get('msgId')}",
                    flush=True,
                )
                publish(conn, send_lock, CALL_TOPIC, json_payload(response))
            if (
                startup_complete
            ):
                print(f"[{now()}] observed startup keyListBle c", flush=True)
                startup_complete_seen.set()
        elif packet_type == 12:
            print(f"[{now()}] gateway PINGREQ", flush=True)
            send_packet(conn, send_lock, mqtt_packet(13, 0))
            print(f"[{now()}] replay -> gateway PINGRESP", flush=True)
        elif packet_type == 14:
            print(f"[{now()}] gateway DISCONNECT", flush=True)
            return
        else:
            print(f"[{now()}] gateway packet type={packet_type} flags=0x{flags:x} payload={payload.hex()}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=48890)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--delay", type=float, default=3.0)
    parser.add_argument("--skip-query", action="store_true")
    parser.add_argument(
        "--private-wifilist",
        default="private/cloud-wifilist-sensitive.json",
        help="private cloud wifiList JSON with gateway password1/password2 for setLockBle AES-128-ECB",
    )
    parser.add_argument("--user-id", default=DEFAULT_USER_ID, help="app/cloud user id to place in generated commands")
    parser.add_argument("--dooropt", type=int, default=1, help="setLockBle params.dooropt; 1 opens/unlocks")
    parser.add_argument("--user-number-id", type=int, default=None, help="setLockBle params.userNumberId")
    parser.add_argument("--wait-query-reply", action="store_true", help="wait for queryPartsAttr response before setLockBle")
    parser.add_argument(
        "--wait-startup-complete",
        action="store_true",
        help="wait until gateway publishes startup keyListBle event with c before replay",
    )
    parser.add_argument(
        "--respond-events",
        action="store_true",
        help="send cloud-like eventResponse messages for gateway /event publishes",
    )
    parser.add_argument(
        "--respond-random-code",
        action="store_true",
        help="send cloud-like reportRandomCode after first gateway encreport",
    )
    args = parser.parse_args()
    if args.private_wifilist and os.path.exists(args.private_wifilist):
        args.gateway_key = gateway_key_from_private(args.private_wifilist)
        print(f"loaded gateway setLockBle key from {args.private_wifilist}", flush=True)
    else:
        args.gateway_key = None
        print(f"gateway key unavailable; {args.private_wifilist} not found", flush=True)
    print(
        f"generated command mode userId={args.user_id} dooropt={args.dooropt} "
        f"userNumberId={args.user_number_id}",
        flush=True,
    )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    sock.listen(5)
    print(f"listening on {args.host}:{args.port} replay experiment", flush=True)

    while True:
        conn, addr = sock.accept()
        threading.Thread(target=handle_client, args=(conn, addr, context, args), daemon=True).start()


if __name__ == "__main__":
    main()
