#!/usr/bin/env python3
import argparse
import binascii
from collections.abc import Mapping
import errno
import json
import string
import socket
import ssl
import struct
import threading
import time


def recv_mqtt(conn, size):
    try:
        return conn.recv(size)
    except (ConnectionError, ssl.SSLError, OSError):
        return b""


def send_mqtt(conn, data):
    try:
        conn.sendall(data)
        return True
    except (ConnectionError, ssl.SSLError, OSError):
        return False


def shutdown_mqtt(conn):
    try:
        conn.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def close_mqtt(conn):
    try:
        conn.close()
    except OSError:
        pass


def client_allowed(addr, allowed_client_ips):
    return not allowed_client_ips or addr[0] in allowed_client_ips


def read_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = recv_mqtt(conn, size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def read_remaining_length(conn):
    multiplier = 1
    value = 0
    raw = bytearray()
    while True:
        encoded = recv_mqtt(conn, 1)
        if not encoded:
            return None, bytes(raw)
        byte = encoded[0]
        raw.append(byte)
        value += (byte & 127) * multiplier
        if (byte & 128) == 0:
            return value, bytes(raw)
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


def mqtt_utf8(buf, offset):
    if offset + 2 > len(buf):
        return None, offset
    size = struct.unpack("!H", buf[offset : offset + 2])[0]
    offset += 2
    value = buf[offset : offset + size].decode("utf-8", errors="replace")
    return value, offset + size


def parse_connect(packet):
    offset = 0
    protocol, offset = mqtt_utf8(packet, offset)
    if protocol is None or offset + 4 > len(packet):
        return {"raw": packet.hex()}

    level = packet[offset]
    flags = packet[offset + 1]
    keepalive = struct.unpack("!H", packet[offset + 2 : offset + 4])[0]
    offset += 4

    client_id, offset = mqtt_utf8(packet, offset)
    result = {
        "protocol": protocol,
        "level": level,
        "flags": f"0x{flags:02x}",
        "keepalive": keepalive,
        "client_id": client_id,
    }

    has_username = bool(flags & 0x80)
    has_password = bool(flags & 0x40)
    has_will = bool(flags & 0x04)

    if has_will:
        will_topic, offset = mqtt_utf8(packet, offset)
        will_payload, offset = mqtt_utf8(packet, offset)
        result["will_topic"] = will_topic
        result["will_payload_hex"] = binascii.hexlify(will_payload.encode()).decode()

    if has_username:
        username, offset = mqtt_utf8(packet, offset)
        result["username"] = username

    if has_password:
        password, offset = mqtt_utf8(packet, offset)
        result["password_hex"] = packet[offset:].hex()

    return result


def parse_subscribe(packet):
    if len(packet) < 2:
        return None, []

    packet_id = struct.unpack("!H", packet[:2])[0]
    offset = 2
    topics = []
    while offset < len(packet):
        topic, offset = mqtt_utf8(packet, offset)
        if topic is None or offset >= len(packet):
            break
        qos = packet[offset]
        offset += 1
        topics.append((topic, qos))
    return packet_id, topics


def parse_publish(flags, packet):
    offset = 0
    topic, offset = mqtt_utf8(packet, offset)
    qos = (flags >> 1) & 0x03
    packet_id = None
    if qos:
        if offset + 2 > len(packet):
            return {"raw": packet.hex()}
        packet_id = struct.unpack("!H", packet[offset : offset + 2])[0]
        offset += 2

    payload = packet[offset:]
    payload_text = payload.decode("utf-8", errors="replace")
    result = {
        "topic": topic,
        "qos": qos,
        "packet_id": packet_id,
        "payload_hex": payload.hex(),
        "payload_text": payload_text,
    }

    json_text = payload_text.rstrip("\x00")
    if json_text.startswith("{") or json_text.startswith("["):
        try:
            result["json"] = json.dumps(json.loads(json_text), ensure_ascii=False, sort_keys=True)
        except json.JSONDecodeError:
            pass

    text = payload.decode("ascii", errors="ignore")
    if len(text) == len(payload) and len(text) % 2 == 0 and all(ch in string.hexdigits for ch in text):
        decoded = bytes.fromhex(text)
        result["ascii_hex_decoded_len"] = len(decoded)
        result["ascii_hex_decoded_head"] = decoded[:32].hex()
        result["ascii_hex_decoded_tail"] = decoded[-32:].hex()

        if len(decoded) >= 16:
            blocks = [decoded[index : index + 16].hex() for index in range(0, len(decoded), 16)]
            result["block16_count"] = len(blocks)
            for index, block in enumerate(blocks):
                result[f"block16_{index:02d}"] = block

    return result


def shorten(value, limit=180):
    text = str(value)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def compact_json_summary(json_text):
    try:
        data = json.loads(json_text.rstrip("\x00"))
    except json.JSONDecodeError:
        return None

    parts = []
    for key in ("msgtype", "func", "eventtype", "msgId", "result", "time", "timestamp", "esn", "wfId"):
        if key in data:
            parts.append(f"{key}={data[key]}")

    for key in ("eventparams", "returnData"):
        value = data.get(key)
        if value not in (None, {}, []):
            if isinstance(value, Mapping):
                value = json.dumps(value, ensure_ascii=False, sort_keys=True)
            parts.append(f"{key}={shorten(value)}")

    return " ".join(parts) if parts else shorten(data)


def compact_publish_summary(flags, payload):
    parsed = parse_publish(flags, payload)
    topic = parsed.get("topic")
    qos = parsed.get("qos")
    packet_id = parsed.get("packet_id")
    prefix = f"PUBLISH topic={topic} qos={qos}"
    if packet_id is not None:
        prefix += f" id={packet_id}"

    if "json" in parsed:
        return f"{prefix} json {compact_json_summary(parsed['payload_text'])}"

    if "ascii_hex_decoded_len" in parsed:
        return (
            f"{prefix} ascii_hex decoded_len={parsed['ascii_hex_decoded_len']} "
            f"head={parsed['ascii_hex_decoded_head']} tail={parsed['ascii_hex_decoded_tail']}"
        )

    return f"{prefix} payload_len={len(bytes.fromhex(parsed['payload_hex']))}"


def iter_verbose_publish_fields(parsed):
    for key, value in parsed.items():
        if key == "payload_text" and "json" in parsed:
            continue
        yield key, value


def should_log_packet(direction, packet, interesting_only):
    if not interesting_only:
        return True

    packet_type, flags, _remaining, _encoded_len, payload = packet
    if packet_type in (1, 2, 8, 9, 14):
        return True
    if packet_type != 3:
        return False

    parsed = parse_publish(flags, payload)
    topic = parsed.get("topic") or ""

    if direction == "cloud -> gateway":
        if "/call" not in topic:
            return False
        json_text = parsed.get("payload_text", "").rstrip("\x00")
        try:
            data = json.loads(json_text)
        except json.JSONDecodeError:
            return True
        return data.get("msgtype") != "eventResponse"

    if direction == "gateway -> cloud":
        json_text = parsed.get("payload_text", "").rstrip("\x00")
        try:
            data = json.loads(json_text)
        except json.JSONDecodeError:
            return False
        return data.get("func") in {"opeBle"} or data.get("msgtype") not in {"event"}

    return True


def read_mqtt_packet(conn):
    first = recv_mqtt(conn, 1)
    if not first:
        return None

    packet_type = first[0] >> 4
    flags = first[0] & 0x0F
    remaining, encoded_len = read_remaining_length(conn)
    if remaining is None:
        return None

    payload = read_exact(conn, remaining)
    return packet_type, flags, remaining, encoded_len, payload


def packet_bytes(packet_type, flags, payload):
    return bytes([(packet_type << 4) | flags]) + encode_remaining_length(len(payload)) + payload


def log_mqtt_packet(direction, packet, verbose_payloads=False):
    packet_type, flags, remaining, encoded_len, payload = packet

    if packet_type == 1:
        parsed = parse_connect(payload)
        print(
            f"[{time.strftime('%H:%M:%S')}] {direction} CONNECT "
            f"client_id={parsed.get('client_id')} username={parsed.get('username')} "
            f"keepalive={parsed.get('keepalive')}",
            flush=True,
        )
    elif packet_type == 3:
        print(f"[{time.strftime('%H:%M:%S')}] {direction} {compact_publish_summary(flags, payload)}", flush=True)
        if verbose_payloads:
            parsed = parse_publish(flags, payload)
            for key, value in iter_verbose_publish_fields(parsed):
                print(f"  {key}: {value}", flush=True)
    elif packet_type == 8:
        packet_id, topics = parse_subscribe(payload)
        for topic, qos in topics:
            print(
                f"[{time.strftime('%H:%M:%S')}] {direction} SUBSCRIBE "
                f"id={packet_id} topic={topic} qos={qos}",
                flush=True,
            )
    elif packet_type == 2:
        print(f"[{time.strftime('%H:%M:%S')}] {direction} CONNACK {payload.hex()}", flush=True)
    elif packet_type == 4:
        packet_id = struct.unpack("!H", payload)[0] if len(payload) == 2 else None
        print(f"[{time.strftime('%H:%M:%S')}] {direction} PUBACK id={packet_id}", flush=True)
    elif packet_type == 9:
        packet_id = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
        granted = payload[2:].hex()
        print(f"[{time.strftime('%H:%M:%S')}] {direction} SUBACK id={packet_id} granted={granted}", flush=True)
    elif packet_type == 12:
        print(f"[{time.strftime('%H:%M:%S')}] {direction} PINGREQ", flush=True)
    elif packet_type == 13:
        print(f"[{time.strftime('%H:%M:%S')}] {direction} PINGRESP", flush=True)
    elif packet_type == 14:
        print(f"[{time.strftime('%H:%M:%S')}] {direction} DISCONNECT", flush=True)
    elif packet_type in (2, 4, 9, 13, 14):
        print(f"[{time.strftime('%H:%M:%S')}] {direction} packet type={packet_type} payload={payload.hex()}", flush=True)
    else:
        print(
            f"[{time.strftime('%H:%M:%S')}] {direction} mqtt packet type={packet_type} "
            f"flags=0x{flags:x} remaining={remaining} payload={payload.hex()}",
            flush=True,
        )


def connect_upstream(host, port, server_name, insecure):
    raw = socket.create_connection((host, port), timeout=15)
    if insecure:
        context = ssl._create_unverified_context()
    else:
        context = ssl.create_default_context()
    conn = context.wrap_socket(raw, server_hostname=server_name)
    conn.settimeout(None)
    print(
        f"[{time.strftime('%H:%M:%S')}] upstream tls ok {host}:{port} "
        f"cipher={conn.cipher()} version={conn.version()}",
        flush=True,
    )
    return conn


def relay_loop(src, dst, direction, verbose_payloads, interesting_only):
    while True:
        packet = read_mqtt_packet(src)
        if packet is None:
            print(f"[{time.strftime('%H:%M:%S')}] {direction} closed", flush=True)
            shutdown_mqtt(dst)
            return

        if should_log_packet(direction, packet, interesting_only):
            log_mqtt_packet(direction, packet, verbose_payloads)
        packet_type, flags, _remaining, _encoded_len, payload = packet
        if not send_mqtt(dst, packet_bytes(packet_type, flags, payload)):
            print(f"[{time.strftime('%H:%M:%S')}] {direction} forward failed", flush=True)
            shutdown_mqtt(src)
            shutdown_mqtt(dst)
            return


def handle_relay_client(
    raw_conn,
    addr,
    context,
    upstream_host,
    upstream_port,
    upstream_server_name,
    insecure_upstream_tls,
    verbose_payloads,
    interesting_only,
):
    print(f"[{time.strftime('%H:%M:%S')}] tcp accepted from {addr[0]}:{addr[1]}", flush=True)
    downstream = None
    upstream = None
    try:
        downstream = context.wrap_socket(raw_conn, server_side=True)
        print(
            f"[{time.strftime('%H:%M:%S')}] downstream tls ok from {addr[0]}:{addr[1]} "
            f"cipher={downstream.cipher()} version={downstream.version()}",
            flush=True,
        )
        upstream = connect_upstream(upstream_host, upstream_port, upstream_server_name, insecure_upstream_tls)

        threads = [
            threading.Thread(
                target=relay_loop,
                args=(downstream, upstream, "gateway -> cloud", verbose_payloads, interesting_only),
                daemon=True,
            ),
            threading.Thread(
                target=relay_loop,
                args=(upstream, downstream, "cloud -> gateway", verbose_payloads, interesting_only),
                daemon=True,
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    except ssl.SSLError as exc:
        print(f"[{time.strftime('%H:%M:%S')}] relay tls failed: {exc}", flush=True)
    except Exception as exc:
        print(f"[{time.strftime('%H:%M:%S')}] relay error: {exc}", flush=True)
    finally:
        for conn in (downstream, upstream, raw_conn):
            if conn:
                close_mqtt(conn)


def handle_fake_client(raw_conn, addr, context, verbose_payloads):
    print(f"[{time.strftime('%H:%M:%S')}] tcp accepted from {addr[0]}:{addr[1]}", flush=True)
    try:
        conn = context.wrap_socket(raw_conn, server_side=True)
        print(
            f"[{time.strftime('%H:%M:%S')}] tls ok from {addr[0]}:{addr[1]} "
            f"cipher={conn.cipher()} version={conn.version()}",
            flush=True,
        )

        while True:
            packet = read_mqtt_packet(conn)
            if packet is None:
                print(f"[{time.strftime('%H:%M:%S')}] connection closed", flush=True)
                return

            packet_type, flags, remaining, encoded_len, payload = packet
            log_mqtt_packet("gateway -> fake", packet, verbose_payloads)

            if packet_type == 1:
                if not send_mqtt(conn, b"\x20\x02\x00\x00"):
                    return
                print(f"[{time.strftime('%H:%M:%S')}] sent CONNACK accepted", flush=True)
            elif packet_type == 3:
                parsed = parse_publish(flags, payload)
                if not verbose_payloads:
                    for key, value in iter_verbose_publish_fields(parsed):
                        print(f"  {key}: {value}", flush=True)
                if parsed.get("qos") == 1 and parsed.get("packet_id") is not None:
                    if not send_mqtt(conn, b"\x40\x02" + struct.pack("!H", parsed["packet_id"])):
                        return
                    print(f"[{time.strftime('%H:%M:%S')}] sent PUBACK id={parsed['packet_id']}", flush=True)
            elif packet_type == 8:
                packet_id, topics = parse_subscribe(payload)
                print(f"  packet_id: {packet_id}", flush=True)
                for topic, qos in topics:
                    print(f"  subscribe: {topic} qos={qos}", flush=True)
                granted = bytes([qos for _, qos in topics])
                body = struct.pack("!H", packet_id) + granted
                if not send_mqtt(conn, b"\x90" + encode_remaining_length(len(body)) + body):
                    return
                print(f"[{time.strftime('%H:%M:%S')}] sent SUBACK id={packet_id}", flush=True)
            elif packet_type == 12:
                if not send_mqtt(conn, b"\xd0\x00"):
                    return
                print(f"[{time.strftime('%H:%M:%S')}] sent PINGRESP", flush=True)
            elif packet_type == 14:
                print(f"[{time.strftime('%H:%M:%S')}] received DISCONNECT", flush=True)
                return
            else:
                print(f"  fixed_header_len={encoded_len.hex()} payload_hex={payload.hex()}", flush=True)
    except ssl.SSLError as exc:
        print(f"[{time.strftime('%H:%M:%S')}] tls failed from {addr[0]}:{addr[1]}: {exc}", flush=True)
    except Exception as exc:
        print(f"[{time.strftime('%H:%M:%S')}] error from {addr[0]}:{addr[1]}: {exc}", flush=True)
    finally:
        if "conn" in locals():
            close_mqtt(conn)
        close_mqtt(raw_conn)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=48890)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--relay-upstream-host")
    parser.add_argument("--relay-upstream-port", type=int, default=48890)
    parser.add_argument("--relay-server-name", default="mqtt-sea.idlespacetech.com")
    parser.add_argument(
        "--allow-client-ip",
        action="append",
        default=[],
        help="only accept downstream clients from this IP; repeat for multiple IPs",
    )
    parser.add_argument(
        "--insecure-upstream-tls",
        action="store_true",
        help="disable certificate verification for the real upstream MQTT/TLS server",
    )
    parser.add_argument(
        "--verbose-payloads",
        action="store_true",
        help="print full payload hex/text and decoded 16-byte blocks",
    )
    parser.add_argument(
        "--interesting-only",
        action="store_true",
        help="suppress routine PUBACK/PING/eventResponse/status chatter in relay mode",
    )
    args = parser.parse_args()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    sock.listen(20)

    if args.relay_upstream_host:
        print(
            f"listening on {args.host}:{args.port}, relaying to "
            f"{args.relay_upstream_host}:{args.relay_upstream_port}",
            flush=True,
        )
    else:
        print(f"listening on {args.host}:{args.port} in fake broker mode", flush=True)

    while True:
        try:
            conn, addr = sock.accept()
        except OSError as exc:
            if exc.errno == errno.EMFILE:
                print(f"[{time.strftime('%H:%M:%S')}] accept failed: too many open files; retrying", flush=True)
                time.sleep(1)
                continue
            raise
        if args.relay_upstream_host and not client_allowed(addr, set(args.allow_client_ip)):
            print(
                f"[{time.strftime('%H:%M:%S')}] rejected downstream from {addr[0]}:{addr[1]}",
                flush=True,
            )
            close_mqtt(conn)
            continue
        if args.relay_upstream_host:
            thread = threading.Thread(
                target=handle_relay_client,
                args=(
                    conn,
                    addr,
                    context,
                    args.relay_upstream_host,
                    args.relay_upstream_port,
                    args.relay_server_name,
                    args.insecure_upstream_tls,
                    args.verbose_payloads,
                    args.interesting_only,
                ),
                daemon=True,
            )
        else:
            thread = threading.Thread(
                target=handle_fake_client,
                args=(conn, addr, context, args.verbose_payloads),
                daemon=True,
            )
        thread.start()


if __name__ == "__main__":
    main()
