"""Check the HACS manifest and the distributable plugin archive."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / "custom_components" / "philips_easykey"


class PluginPackageTest(unittest.TestCase):
    def test_hacs_manifest_matches_integration(self):
        hacs = json.loads((ROOT / "hacs.json").read_text(encoding="utf-8"))
        manifest = json.loads((COMPONENT / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["domain"], "philips_easykey")
        self.assertTrue(hacs["name"])
        self.assertTrue(hacs["render_readme"])
        for key in ("domain", "name", "version", "documentation", "issue_tracker", "codeowners"):
            self.assertTrue(manifest.get(key), f"manifest.json is missing {key}")
        for assets in ("icon.png", "logo.png"):
            self.assertTrue((COMPONENT / "brand" / assets).is_file())

    def test_build_archive_contains_component_only(self):
        with tempfile.TemporaryDirectory() as temp:
            subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "build-plugin.py"), temp],
                check=True, capture_output=True, text=True,
            )
            archive_path = Path(temp) / "philips_easykey.zip"
            with zipfile.ZipFile(archive_path) as archive:
                names = set(archive.namelist())
            self.assertIn("custom_components/philips_easykey/manifest.json", names)
            self.assertIn("custom_components/philips_easykey/brand/icon.png", names)
            self.assertIn("custom_components/philips_easykey/translations/ru.json", names)
            for name in names:
                self.assertTrue(name.startswith("custom_components/philips_easykey/"), name)
                self.assertNotIn("__pycache__", name)
                self.assertFalse(name.endswith((".pyc", ".pyo")), name)
                self.assertNotIn("device.json", name)
                self.assertNotIn("mqtt.crt", name)
                self.assertNotIn("mqtt.key", name)
                self.assertNotIn("cloud-wifilist", name)


if __name__ == "__main__":
    unittest.main()
