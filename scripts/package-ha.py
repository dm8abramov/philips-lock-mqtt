"""Build the HA component and its private connection files in a local directory."""
import argparse
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import lock_protocol as protocol


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="New directory for the HA config files")
    dest = parser.parse_args().destination
    if dest.exists():
        parser.error("Choose a new directory")
    dest.mkdir(mode=0o700, parents=True)
    config = dest / "philips_easykey"
    config.mkdir(mode=0o700)
    for name in ("mqtt.crt", "mqtt.key"):
        shutil.copyfile(ROOT / "certs" / name, config / name)
        (config / name).chmod(0o600)
    profile = dict(gateway_sn=protocol.GATEWAY_SN, lock_sn=protocol.LOCK_SN,
                   model=protocol.LOCK_MODEL, mac=protocol.LOCK_MAC, user_id=protocol.DEFAULT_USER_ID)
    path = config / "device.json"
    path.write_text(json.dumps(profile) + "\n")
    path.chmod(0o600)
    shutil.copytree(ROOT / "custom_components" / "philips_easykey",
                    dest / "custom_components" / "philips_easykey",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


if __name__ == "__main__":
    main()
