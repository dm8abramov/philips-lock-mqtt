"""Read and write the status file shared with the telemetry add-on."""

import asyncio
from dataclasses import asdict
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
import time

from .control import SOCKET_PATH, request_unlock
from .gateway import Reading

STATUS_PATH = Path("/share/philips_easykey/status.json")
MAX_STATUS_AGE = 15


def write_status(path: Path, reading: Reading) -> None:
    with NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False) as file:
        temp = Path(file.name)
        try:
            json.dump({"timestamp": time.time(), **asdict(reading)}, file)
            file.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def read_status(path: Path) -> Reading:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Reading()
    if not isinstance(data, dict) or data.get("available") is not True:
        return Reading()
    stamp = data.get("timestamp")
    now = time.time()
    if type(stamp) not in (int, float) or not now - MAX_STATUS_AGE <= stamp <= now:
        return Reading()
    unlocked = data.get("unlocked")
    battery = data.get("battery")
    return Reading(
        True,
        unlocked if isinstance(unlocked, bool) else None,
        battery if type(battery) is int and 0 <= battery <= 100 else None,
    )


class AddonGateway:
    """Provide the existing entities with readings from the add-on."""

    def __init__(self, hass, lock_sn, on_update, control_key=None):
        self.hass = hass
        self.lock_sn = lock_sn
        self.on_update = on_update
        self.control_key = control_key
        self.reading = Reading()
        self.task = None

    @property
    def can_unlock(self):
        return self.control_key is not None

    async def unlock(self):
        await request_unlock(SOCKET_PATH, self.control_key)

    async def start(self):
        self.reading = await self.hass.async_add_executor_job(read_status, STATUS_PATH)
        self.task = self.hass.async_create_background_task(
            self.poll(), "Philips EasyKey add-on status"
        )

    async def poll(self):
        while True:
            await asyncio.sleep(3)
            reading = await self.hass.async_add_executor_job(read_status, STATUS_PATH)
            if reading != self.reading:
                self.reading = reading
                self.on_update(reading)

    async def stop(self):
        if self.task is not None:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            self.task = None
