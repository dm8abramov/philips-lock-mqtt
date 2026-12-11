"""Use the enrolled gateway session for a single explicit lock operation."""

import asyncio
import base64
import hashlib
import secrets
import time

from philips_easykey import mqtt
from philips_easykey.control import ControlError
from philips_easykey.gateway import Gateway
from protected_report import ProtectedReports


class PairedGateway(Gateway):
    def __init__(self, profile, host, key):
        super().__init__(profile, host, lambda _: None, acknowledge_report=self.acknowledge)
        self.reports = ProtectedReports(key)
        self.session = None
        self.challenge = None
        self.in_progress = asyncio.Lock()

    def acknowledge(self, writer, payload):
        report = self.reports.receive(payload)
        if report is None:
            return None
        self.session = writer
        self.challenge = report.challenge
        return report.acknowledgement()

    def make_unlock(self):
        profile = self.profile
        now = int(time.time())
        timestamp = str(now)
        message_id = secrets.randbelow(1000000000)
        challenge = f"{profile.gateway_sn}{self.challenge}{now // 20}".upper().encode()
        token = int.from_bytes(hashlib.sha256(challenge).digest()[:4], "little") % 1000000
        request = mqtt.json_payload({
            "msgtype": "request", "msgId": message_id, "func": "setLockBle",
            "params": {"dooropt": 1, "userNumberId": None, "offlinePwd": f"{token:06d}"},
            "userId": profile.user_id, "wfId": profile.gateway_sn,
            "esn": profile.lock_sn, "timestamp": timestamp,
        })
        if len(request) > 240:
            raise ControlError("rejected")
        cipher = self.reports.cipher.encryptor()
        payload = cipher.update(request.ljust(240, b"\t")) + cipher.finalize()
        return {
            "func": "setLockBle", "userId": profile.user_id, "msgId": str(message_id),
            "wfId": profile.gateway_sn, "versionType": "", "tenant": None,
            "timestamp": timestamp, "encrypt": base64.b64encode(payload).decode("ascii"),
            "clientId": f"app:{profile.user_id}",
        }

    async def unlock(self):
        if self.in_progress.locked():
            raise ControlError("busy")
        async with self.in_progress:
            writer = self.active
            if writer is None or writer is not self.session or not self.reading.available:
                raise ControlError("unavailable")
            try:
                if await self.request(writer, self.status_request(), 8) != 200:
                    raise ControlError("unavailable")
            except OSError:
                raise ControlError("unavailable") from None
            if writer is not self.active or writer is not self.session:
                raise ControlError("unavailable")
            if self.reading.unlocked is True:
                return
            command = self.make_unlock()
            try:
                if await self.request(writer, command, 12) != 200:
                    raise ControlError("rejected")
            except OSError:
                raise ControlError("unknown") from None
