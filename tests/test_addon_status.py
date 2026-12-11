"""Verify that the add-on handoff reports current readings and rejects stale ones."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from custom_components.philips_easykey.addon_status import MAX_STATUS_AGE, read_status, write_status
from custom_components.philips_easykey.gateway import Reading


class AddonStatusTest(unittest.TestCase):
    def test_round_trip_and_disconnect(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "status.json"
            self.assertEqual(read_status(path), Reading())
            for reading in (Reading(True), Reading(True, False, 0), Reading(True, True, 86), Reading()):
                write_status(path, reading)
                self.assertEqual(read_status(path), reading)

    def test_stale_status_is_unavailable(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "status.json"
            write_status(path, Reading(True, False, 86))
            data = json.loads(path.read_text())
            data["timestamp"] = time.time() - MAX_STATUS_AGE - 1
            path.write_text(json.dumps(data))
            self.assertEqual(read_status(path), Reading())
