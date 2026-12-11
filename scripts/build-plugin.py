"""Build a distributable Home Assistant integration archive.

The archive mirrors the Home Assistant config directory and can be unpacked
into /config. Local secrets (device.json, TLS keys, captured cloud data) are
never included.
"""
import argparse
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / "custom_components" / "philips_easykey"
IGNORED_PARTS = {"__pycache__", ".DS_Store", ".idea"}
IGNORED_SUFFIXES = {".pyc", ".pyo"}
REQUIRED_MANIFEST_KEYS = (
    "domain", "name", "version", "documentation", "issue_tracker", "codeowners",
)


def component_files():
    """Yield component files without caches or operating-system metadata."""
    for path in sorted(COMPONENT.rglob("*")):
        if not path.is_file():
            continue
        if IGNORED_PARTS.intersection(path.parts) or path.suffix in IGNORED_SUFFIXES:
            continue
        yield path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", nargs="?", type=Path, default=ROOT / "dist",
                        help="Directory for the archive (default: dist)")
    args = parser.parse_args()

    manifest = json.loads((COMPONENT / "manifest.json").read_text(encoding="utf-8"))
    missing = [key for key in REQUIRED_MANIFEST_KEYS if not manifest.get(key)]
    if missing:
        parser.error(f"manifest.json is missing: {', '.join(missing)}")

    if not (COMPONENT / "brand" / "icon.png").is_file():
        parser.error("custom_components/philips_easykey/brand/icon.png is missing")

    args.destination.mkdir(parents=True, exist_ok=True)
    archive_path = args.destination / f"{manifest['domain']}.zip"
    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in component_files():
            archive.write(path, path.relative_to(ROOT).as_posix())
    print(archive_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
