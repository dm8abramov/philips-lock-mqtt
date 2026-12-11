"""Exercise the local control channel without a physical lock."""

import asyncio
from pathlib import Path
import tempfile
import unittest

from custom_components.philips_easykey.control import (
    ControlError, close_stream, request_unlock, start_control_server,
)


class ControlTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory(dir="/tmp", prefix="philips-control-")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "control.sock"
        self.key = b"x" * 32
        self.calls = 0

    async def unlock(self):
        self.calls += 1

    async def test_authenticated_request_is_the_only_one_forwarded(self):
        async with await start_control_server(self.path, self.key, self.unlock):
            with self.assertRaises(ControlError):
                await request_unlock(self.path, b"y" * 32)
            self.assertEqual(self.calls, 0)
            await request_unlock(self.path, self.key)
            self.assertEqual(self.calls, 1)

    async def test_gateway_failure_reaches_ha(self):
        async def reject():
            raise ControlError("rejected")

        async with await start_control_server(self.path, self.key, reject):
            with self.assertRaisesRegex(ControlError, "rejected"):
                await request_unlock(self.path, self.key)
