"""Verify that the integration's single form stores private add-on settings."""

import stat
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from custom_components import philips_easykey
from custom_components.philips_easykey.configuration import (
    SETUP_FILE,
    SetupError,
    load_addon_setup,
    save_addon_setup,
)


class ManagedSetupTest(unittest.TestCase):
    def test_integration_does_not_expose_a_module_as_a_setup_hook(self):
        self.assertFalse(hasattr(philips_easykey, "setup"))

    def test_setup_retains_keys_on_edit_and_does_not_replace_valid_settings_on_error(self):
        values = {
            "gateway_host": "192.0.2.10", "gateway_sn": "test-gateway",
            "lock_sn": "test-lock", "model": "test-model", "mac": "test-mac",
            "user_id": "test-user", "gateway_key": "45" * 16,
            "tls_private_key": "test-pem", "enable_unlock": True,
        }
        with TemporaryDirectory() as directory, patch(
            "custom_components.philips_easykey.configuration.tls_from_key"
        ) as validate_tls:
            save_addon_setup(directory, values)
            saved = load_addon_setup(directory)
            validate_tls.assert_called_once_with("test-pem")
            self.assertEqual(len(bytes.fromhex(saved["control_key"])), 32)
            self.assertEqual(stat.S_IMODE((Path(directory) / SETUP_FILE).stat().st_mode), 0o600)
            edited = {**values, "gateway_host": "192.0.2.20", "gateway_key": "", "tls_private_key": ""}
            save_addon_setup(directory, edited, saved)
            updated = load_addon_setup(directory)
            self.assertEqual(updated["gateway_host"], "192.0.2.20")
            for key in ("gateway_key", "tls_private_key", "control_key"):
                self.assertEqual(updated[key], saved[key])
            with self.assertRaises(SetupError):
                save_addon_setup(directory, {**edited, "gateway_key": "bad"}, updated)
            self.assertEqual(load_addon_setup(directory), updated)
