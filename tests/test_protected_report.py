"""Verify the add-on's decoder using a synthetic gateway report."""

import json
import unittest

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    Cipher = None


@unittest.skipIf(Cipher is None, "Install addon/requirements.txt to test the protected exchange")
class ProtectedReportTest(unittest.TestCase):
    def test_ack_only_carries_the_message_identifier(self):
        from addon.protected_report import ProtectedReports

        key = bytes(16)
        handler = ProtectedReports(key)
        report = {
            "msgtype": "encryptevent", "func": "reportRandomCode", "msgId": 18,
            "eventparams": {"randomCode": "synthetic"},
        }

        def encode(data):
            raw = json.dumps(data).encode()
            raw += b"\x00" * (-len(raw) % 16)
            cipher = Cipher(algorithms.AES128(key), modes.ECB()).encryptor()
            return (cipher.update(raw) + cipher.finalize()).hex()

        decoded = handler.receive(encode(report))
        ack = decoded.acknowledgement()
        self.assertEqual(ack["msgId"], 18)
        self.assertEqual(ack["result"], 1)
        self.assertEqual(ack["eventparams"], {})
        self.assertNotIn("synthetic", json.dumps(ack))
        self.assertIsNone(handler.receive(encode({**report, "func": "other"})))
        self.assertIsNone(handler.receive(encode({**report, "eventparams": []})))
        self.assertIsNone(handler.receive("00"))
