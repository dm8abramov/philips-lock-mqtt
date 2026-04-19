#!/usr/bin/env python3
import argparse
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


def iter_encreports(path):
    lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    seen = set()

    for index, line in enumerate(lines):
        hex_payload = None
        if "topic=/orangeiot/" in line and "/encreport" in line and "payload=" in line:
            hex_payload = line.rsplit("payload=", 1)[1].strip()
        elif "topic=/orangeiot/" in line and "/encreport" in line:
            for next_line in lines[index + 1 : index + 8]:
                if "payload_text:" in next_line:
                    hex_payload = next_line.split("payload_text:", 1)[1].strip()
                    break

        if not hex_payload or not re.fullmatch(r"[0-9a-fA-F]+", hex_payload):
            continue
        if hex_payload in seen:
            continue
        seen.add(hex_payload)
        yield index + 1, bytes.fromhex(hex_payload)


def strip_padding(plaintext):
    return plaintext.rstrip(b"\x00\t\r\n ")


def mask_sensitive(data):
    eventparams = data.get("eventparams")
    if isinstance(eventparams, dict) and isinstance(eventparams.get("randomCode"), str):
        value = eventparams["randomCode"]
        eventparams["randomCode"] = f"<masked:{len(value)} chars>"
    return data


def main():
    parser = argparse.ArgumentParser(description="Decrypt captured MQTT /encreport payloads")
    parser.add_argument("paths", nargs="+", help="logs containing /encreport payloads")
    parser.add_argument(
        "--private",
        default="private/cloud-wifilist-sensitive.json",
        help="private cloud wifiList JSON with gateway password1/password2",
    )
    parser.add_argument(
        "--show-sensitive",
        action="store_true",
        help="print raw randomCode values instead of masking them",
    )
    args = parser.parse_args()

    key = gateway_key(args.private)
    found = False
    for path in args.paths:
        for line_no, ciphertext in iter_encreports(path):
            found = True
            plaintext = strip_padding(openssl_decrypt_aes_128_ecb(ciphertext, key))
            print(f"--- {path}:{line_no} bytes={len(ciphertext)}")
            try:
                data = json.loads(plaintext.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                print(plaintext.hex())
                continue
            if not args.show_sensitive:
                data = mask_sensitive(data)
            print(json.dumps(data, ensure_ascii=False, sort_keys=True))

    if not found:
        raise SystemExit("no /encreport payloads found")


if __name__ == "__main__":
    main()
