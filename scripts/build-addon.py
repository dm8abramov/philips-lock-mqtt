"""Build a Home Assistant local add-on archive for the enrolled gateway."""

import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
SLUG = "philips_easykey_telemetry"
FILES = (
    "config.yaml", "Dockerfile", ".dockerignore", "DOCS.md",
    "translations/en.yaml", "translations/ru.yaml",
    "addon/requirements.txt", "addon/run.py", "addon/protected_report.py",
    "addon/paired_gateway.py", "addon/settings.py",
    "custom_components/philips_easykey/addon_status.py",
    "custom_components/philips_easykey/const.py",
    "custom_components/philips_easykey/control.py",
    "custom_components/philips_easykey/gateway.py",
    "custom_components/philips_easykey/mqtt.py",
    "custom_components/philips_easykey/mqtt.crt",
    "custom_components/philips_easykey/configuration.py",
    "custom_components/philips_easykey/telemetry.py",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", nargs="?", type=Path, default=ROOT / "dist")
    destination = parser.parse_args().destination
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / f"{SLUG}.zip"
    with ZipFile(target, "w", ZIP_DEFLATED) as archive:
        for name in FILES:
            archive.write(ROOT / name, f"{SLUG}/{name}")
    print(target)


if __name__ == "__main__":
    main()
