#!/usr/bin/env python3
import argparse
import base64
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


def gateway_key(private_path):
    data = json.loads(Path(private_path).read_text(encoding="utf-8"))
    for device in data["data"]["wifiList"]:
        if device.get("deviceType") == "GATEWAY":
            return bytes.fromhex(device["password1"] + device["password2"])
    raise SystemExit(f"no GATEWAY password fields found in {private_path}")


def iter_encrypts(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    seen = set()

    for line in text.splitlines():
        if not line.startswith("  json: "):
            continue
        try:
            data = json.loads(line[8:])
        except json.JSONDecodeError:
            continue
        encrypt = data.get("encrypt")
        if data.get("func") == "setLockBle" and encrypt and encrypt not in seen:
            seen.add(encrypt)
            yield data.get("msgId", "unknown"), encrypt

    for index, match in enumerate(re.finditer(r'"encrypt": "([^"]+)"', text), start=1):
        encrypt = match.group(1)
        if encrypt in seen:
            continue
        seen.add(encrypt)
        yield f"match-{index}", encrypt


def openssl_decrypt_aes_128_ecb(ciphertext, key):
    with tempfile.NamedTemporaryFile(delete=False) as input_file:
        input_file.write(ciphertext)
        input_path = input_file.name
    with tempfile.NamedTemporaryFile(delete=False) as output_file:
        output_path = output_file.name

    try:
        subprocess.run(
            [
                "openssl",
                "enc",
                "-aes-128-ecb",
                "-d",
                "-nopad",
                "-nosalt",
                "-K",
                key.hex(),
                "-in",
                input_path,
                "-out",
                output_path,
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return Path(output_path).read_bytes()
    finally:
        for path in (input_path, output_path):
            try:
                os.unlink(path)
            except OSError:
                pass


def strip_padding(plaintext):
    return plaintext.rstrip(b"\x00\t\r\n ")


def main():
    parser = argparse.ArgumentParser(description="Decrypt captured MQTT setLockBle.encrypt payloads")
    parser.add_argument("paths", nargs="+", help="logs or markdown files containing setLockBle encrypt fields")
    parser.add_argument(
        "--private",
        default="private/cloud-wifilist-sensitive.json",
        help="private cloud wifiList JSON with gateway password1/password2",
    )
    args = parser.parse_args()

    key = gateway_key(args.private)
    for path in args.paths:
        for label, encrypt in iter_encrypts(path):
            ciphertext = base64.b64decode(encrypt, validate=True)
            plaintext = strip_padding(openssl_decrypt_aes_128_ecb(ciphertext, key))
            print(f"--- {path} {label} bytes={len(ciphertext)}")
            print(plaintext.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
