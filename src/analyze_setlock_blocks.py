#!/usr/bin/env python3
import argparse
import base64
import json
import re


def iter_payload_json(path):
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            if not line.startswith("  payload_text: "):
                continue
            text = line.split(": ", 1)[1].strip().split("\x00")[0]
            if not text.startswith("{"):
                continue
            try:
                yield json.loads(text)
            except json.JSONDecodeError:
                continue


def iter_notes_encrypts(path):
    with open(path, encoding="utf-8", errors="replace") as file:
        text = file.read()
    for index, match in enumerate(re.finditer(r'"encrypt": "([^"]+)"', text), start=1):
        yield {"msgId": f"notes-{index}", "timestamp": "", "encrypt": match.group(1)}


def blocks_for_encrypt(encrypt):
    raw = base64.b64decode(encrypt, validate=True)
    if len(raw) % 16 != 0:
        raise ValueError(f"decoded encrypt length is not block-aligned: {len(raw)}")
    return [raw[index : index + 16].hex() for index in range(0, len(raw), 16)]


def main():
    parser = argparse.ArgumentParser(description="Compare 16-byte blocks in captured setLockBle.encrypt values")
    parser.add_argument("paths", nargs="+", help="MITM logs and/or docs/notes.md")
    args = parser.parse_args()

    samples = []
    for path in args.paths:
        if path.endswith(".md"):
            candidates = iter_notes_encrypts(path)
        else:
            candidates = (
                data
                for data in iter_payload_json(path)
                if data.get("func") == "setLockBle" and data.get("encrypt")
            )

        for data in candidates:
            blocks = blocks_for_encrypt(data["encrypt"])
            samples.append(
                {
                    "path": path,
                    "msgId": data.get("msgId"),
                    "timestamp": data.get("timestamp"),
                    "blocks": blocks,
                }
            )

    if not samples:
        raise SystemExit("no setLockBle.encrypt samples found")

    print(f"samples={len(samples)} blocks={len(samples[0]['blocks'])}")
    for sample in samples:
        print(
            f"{sample['msgId']} timestamp={sample['timestamp']} "
            f"path={sample['path']} block0={sample['blocks'][0]}"
        )

    print("\nper-block uniqueness:")
    for index in range(len(samples[0]["blocks"])):
        values = [sample["blocks"][index] for sample in samples]
        print(f"{index:02d} unique={len(set(values))}/{len(values)}")

    print("\nblocks:")
    for index in range(len(samples[0]["blocks"])):
        print(f"block {index:02d}")
        for sample in samples:
            print(f"  {sample['msgId']}: {sample['blocks'][index]}")


if __name__ == "__main__":
    main()
