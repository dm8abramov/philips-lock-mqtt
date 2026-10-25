#!/usr/bin/env python3
"""Local-only web controller and MQTT/TLS broker for the known Philips gateway."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import ssl
import struct
import threading
import time

import lock_protocol as protocol
from telemetry import Activity, Telemetry

ROOT = Path(__file__).resolve().parent.parent


class Controller:
    def __init__(self, key):
        self.key = key
        self.lock = threading.RLock()
        self.command_lock = threading.Lock()
        self.session = None
        self.activity = Activity()
        self.disconnected_at = None
        self.last_result = None

    def note(self, text):
        with self.lock:
            self.activity.add(text)

    def snapshot(self):
        with self.lock:
            s = self.session
            return {
                "connected": s is not None,
                "can_refresh": bool(s and s.subscribed),
                "ready": bool(s and s.subscribed and s.random_code),
                "readiness": {
                    "command_channel": bool(s and s.subscribed),
                    "unlock_auth": bool(s and s.random_code),
                    "access_lists_received": bool(s and 'c' in s.telemetry.key_groups),
                },
                "busy": self.command_lock.locked(),
                "open_status": s.status.get("openStatus") if s else None,
                "battery": s.status.get("power") if s else None,
                "updated": s.telemetry.status_updated if s else None,
                "telemetry": s.telemetry.snapshot() if s else None,
                "disconnected_at": self.disconnected_at,
                "identity": {"gateway_sn": protocol.GATEWAY_SN, "lock_sn": protocol.LOCK_SN, "lock_mac": protocol.LOCK_MAC},
                "result": self.last_result,
                **self.activity.snapshot(),
            }

    def command(self, action):
        if not self.command_lock.acquire(blocking=False):
            raise ValueError("Дождитесь завершения текущей команды")
        try:
            with self.lock:
                s = self.session
                if not s or not s.subscribed:
                    raise ValueError("Канал команд шлюза ещё не подключён")
                if action == "unlock" and not s.random_code:
                    raise ValueError("Ожидаем данные для открытия от шлюза. Обновление состояния доступно")
            self.note("Запрос состояния замка")
            s.request(protocol.make_query_parts_attr(protocol.DEFAULT_USER_ID, str(int(time.time())), secrets.randbelow(1000000000)), 8)
            if action == "unlock":
                # Generate immediately before sending: the password has a short lifetime.
                stamp = str(int(time.time()))
                pwd = protocol.offline_pwd_from_random_code(protocol.GATEWAY_SN, s.random_code, stamp)
                payload = protocol.make_set_lock_ble(protocol.DEFAULT_USER_ID, stamp, secrets.randbelow(1000000000), 1, None, pwd, self.key)
                self.note("Отправлена команда открытия")
                s.request(payload, 12)
                result = "Шлюз подтвердил команду открытия. Фактическое состояние — в карточке замка."
            else:
                result = "Шлюз ответил на запрос состояния"
            with self.lock:
                self.last_result = result
            self.note(result)
            return result
        finally:
            self.command_lock.release()


class Session:
    def __init__(self, controller, conn):
        self.controller = controller
        self.conn = conn
        self.send_lock = threading.Lock()
        self.pending = {}
        self.subscribed = False
        self.ready_announced = False
        self.random_code = None
        self.telemetry = Telemetry(controller.activity)
        self.status = self.telemetry.status

    def publish(self, data):
        protocol.publish(self.conn, self.send_lock, protocol.CALL_TOPIC, protocol.json_payload(data))

    def announce_ready(self):
        with self.controller.lock:
            if (self.controller.session is self and self.subscribed and self.random_code
                    and not self.ready_announced):
                self.ready_announced = True
                self.controller.note("Шлюз готов к управлению")

    def request(self, payload, timeout):
        event = threading.Event()
        slot = {"event": event, "response": None}
        msg_id = str(payload["msgId"])
        with self.controller.lock:
            if self.controller.session is not self:
                raise ValueError("Соединение со шлюзом изменилось. Повторите запрос")
            self.pending[msg_id] = slot
        try:
            self.publish(payload)
            if not event.wait(timeout):
                raise ValueError("Нет подтверждения от шлюза. Проверьте состояние замка перед повтором")
            response = slot["response"]
            if response is None:
                raise ValueError("Связь со шлюзом потеряна")
            if response.get("code") != 200:
                raise ValueError(f"Шлюз отклонил команду: код {response.get('code')}")
        finally:
            with self.controller.lock:
                self.pending.pop(msg_id, None)

    def receive_publish(self, flags, body):
        topic, qos, packet_id, text = protocol.parse_publish(flags, body)
        with self.controller.lock:
            self.telemetry.last_seen = time.time()
        if qos == 1:
            protocol.send_packet(self.conn, self.send_lock, protocol.mqtt_packet(4, 0, struct.pack("!H", packet_id)))
        if topic == f"/orangeiot/{protocol.GATEWAY_SN}/encreport":
            data = protocol.decrypt_encreport_payload(text, self.controller.key)
            if data.get("func") == "reportRandomCode":
                code = data.get("eventparams", {}).get("randomCode")
                if isinstance(code, str) and code:
                    self.publish(protocol.make_report_random_code(data))
                    with self.controller.lock:
                        self.random_code = code
                    self.announce_ready()
            return
        data = protocol.parse_json_payload(text)
        if not isinstance(data, dict):
            return
        with self.controller.lock:
            if topic == protocol.REPLY_TOPIC:
                slot = self.pending.get(str(data.get("msgId")))
                if slot is not None:
                    slot["response"] = data
                    slot["event"].set()
            if topic != protocol.EVENT_TOPIC:
                return
            if data.get("esn") in (None, protocol.LOCK_SN):
                self.telemetry.receive(data)
        if data.get("msgtype") == "event":
            self.publish(protocol.make_event_response(data))

    def run(self):
        identified = False
        while True:
            packet = protocol.read_mqtt_packet(self.conn)
            if packet is None:
                return
            kind, flags, body = packet
            with self.controller.lock:
                self.telemetry.last_seen = time.time()
            if kind == 1 and not identified:
                name, level, keepalive, client_id, username = protocol.parse_connect(body)
                if name != "MQTT" or level != 4 or client_id != f"wf:{protocol.GATEWAY_SN}" or username != protocol.GATEWAY_SN:
                    return
                self.conn.settimeout(max(90, keepalive * 1.5))
                with self.controller.lock:
                    old = self.controller.session
                    self.controller.session = self
                if old:
                    try:
                        old.conn.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                identified = True
                protocol.send_packet(self.conn, self.send_lock, b"\x20\x02\x00\x00")
                self.controller.note("Шлюз подключён")
            elif not identified:
                return
            elif kind == 8:
                packet_id, topics = protocol.parse_subscribe(body)
                protocol.send_packet(self.conn, self.send_lock, protocol.mqtt_packet(9, 0, struct.pack("!H", packet_id) + bytes(q for _, q in topics)))
                with self.controller.lock:
                    # Further subscriptions do not remove the existing command channel.
                    self.subscribed = self.subscribed or any(t == protocol.CALL_TOPIC for t, _ in topics)
                self.announce_ready()
            elif kind == 3:
                self.receive_publish(flags, body)
            elif kind == 12:
                protocol.send_packet(self.conn, self.send_lock, protocol.mqtt_packet(13, 0))
            elif kind == 14:
                return


def serve_gateway(listener, context, controller, gateway_ip):
    def handle(raw):
        session = None
        try:
            raw.settimeout(15)
            with context.wrap_socket(raw, server_side=True) as conn:
                session = Session(controller, conn)
                session.run()
        except (OSError, ValueError, IndexError, KeyError, struct.error):
            controller.note("Соединение со шлюзом прервано или получено некорректное сообщение")
        finally:
            raw.close()
            with controller.lock:
                if session:
                    for slot in session.pending.values():
                        slot["event"].set()
                if controller.session is session and session is not None:
                    controller.session = None
                    controller.disconnected_at = time.time()
                    controller.note("Шлюз отключён")
    while True:
        try:
            raw, addr = listener.accept()
        except OSError:
            return
        if addr[0] != gateway_ip:
            raw.close()
            continue
        threading.Thread(target=handle, args=(raw,), daemon=True).start()


def make_handler(controller, port):
    token = secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def respond(self, code, body, mime="application/json; charset=utf-8"):
            if not isinstance(body, bytes):
                body = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(body)

        def valid_host(self):
            return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

        def do_GET(self):
            if not self.valid_host():
                return self.respond(403, {"error": "Недопустимый адрес"})
            if self.path == "/api/state":
                return self.respond(200, {**controller.snapshot(), "token": token})
            assets = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/style.css": ("style.css", "text/css; charset=utf-8")}
            if self.path not in assets:
                return self.respond(404, {"error": "Не найдено"})
            name, mime = assets[self.path]
            self.respond(200, (ROOT / "src" / "web" / name).read_bytes(), mime)

        def do_POST(self):
            if not self.valid_host() or self.headers.get("X-Lock-Token") != token:
                return self.respond(403, {"error": "Обновите страницу и повторите запрос"})
            if self.path not in ("/api/unlock", "/api/refresh"):
                return self.respond(404, {"error": "Не найдено"})
            try:
                result = controller.command("unlock" if self.path.endswith("unlock") else "refresh")
                self.respond(200, {"message": result})
            except (ValueError, OSError) as exc:
                message = str(exc) if isinstance(exc, ValueError) else "Ошибка связи со шлюзом"
                controller.note(message)
                self.respond(409, {"error": message})
            except Exception:
                controller.note("Не удалось подготовить команду")
                self.respond(500, {"error": "Не удалось подготовить команду. Проверьте OpenSSL и локальные ключи"})
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--web-port", type=int, default=8080)
    parser.add_argument("--mqtt-port", type=int, default=48890)
    parser.add_argument("--gateway-ip", default="192.168.0.64")
    parser.add_argument("--cert", default=str(ROOT / "certs/mqtt.crt"))
    parser.add_argument("--key", default=str(ROOT / "certs/mqtt.key"))
    parser.add_argument("--private-wifilist", default=str(ROOT / "private/cloud-wifilist-sensitive.json"))
    args = parser.parse_args()
    controller = Controller(protocol.gateway_key_from_private(args.private_wifilist))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", args.mqtt_port))
        listener.listen(5)
        with ThreadingHTTPServer(("127.0.0.1", args.web_port), make_handler(controller, args.web_port)) as web:
            threading.Thread(target=serve_gateway, args=(listener, context, controller, args.gateway_ip), daemon=True).start()
            print(f"Управление замком: http://127.0.0.1:{args.web_port}", flush=True)
            print(f"Ожидание шлюза {args.gateway_ip} на MQTT/TLS порту {args.mqtt_port}", flush=True)
            try:
                web.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
