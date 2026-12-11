"""Acknowledge session reports from a gateway enrolled with this broker."""

from dataclasses import dataclass, field
import json
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


@dataclass(frozen=True)
class SessionReport:
    message_id: int | str
    challenge: str = field(repr=False)

    def acknowledgement(self):
        return {
            "msgtype": "encryptevent",
            "func": "reportRandomCode",
            "msgId": self.message_id,
            "timestamp": str(int(time.time())),
            "result": 1,
            "eventparams": {},
        }


class ProtectedReports:
    def __init__(self, gateway_key: bytes):
        self.cipher = Cipher(algorithms.AES128(gateway_key), modes.ECB())

    def receive(self, payload: str) -> SessionReport | None:
        if not payload or len(payload) > 8192:
            return None
        try:
            ciphertext = bytes.fromhex(payload)
            decryptor = self.cipher.decryptor()
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            report = json.loads(plaintext.rstrip(b"\x00\t\r\n ").decode("utf-8"))
        except ValueError:
            return None
        if (
            not isinstance(report, dict)
            or report.get("msgtype") != "encryptevent"
            or report.get("func") != "reportRandomCode"
        ):
            return None
        message_id = report.get("msgId")
        if type(message_id) is not int and not (
            isinstance(message_id, str)
            and 1 <= len(message_id) <= 16
            and message_id.isascii()
            and message_id.isdecimal()
        ):
            return None
        params = report.get("eventparams")
        if not isinstance(params, dict):
            return None
        if not isinstance(params.get("randomCode"), str) or not params["randomCode"]:
            return None
        return SessionReport(message_id, params["randomCode"])
