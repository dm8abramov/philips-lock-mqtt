#!/usr/bin/env python3
import argparse
import base64
import binascii
import getpass
import hashlib
import json
import subprocess
from pathlib import Path


GATEWAY_SN = "2T5C244110330"
LOCK_SN = "61A2243910501"
LOCK_MAC = "C071AA10039E"
USER_ID = "6839a614949c5e2129e1f118"


def load_set_lock_payloads(path):
    payloads = []
    for line_no, line in enumerate(Path(path).read_text(errors="replace").splitlines(), 1):
        if "payload_text:" not in line or '"func":"setLockBle"' not in line or '"encrypt"' not in line:
            continue
        text = line.split("payload_text:", 1)[1].strip().rstrip("\x00")
        try:
            data = json.loads(text)
            raw = base64.b64decode(data["encrypt"], validate=True)
        except (KeyError, ValueError, json.JSONDecodeError, binascii.Error):
            continue
        payloads.append((line_no, data, raw))
    return payloads


def maybe_hex(value):
    text = value.strip()
    if len(text) % 2 != 0:
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def maybe_base64(value):
    text = value.strip()
    try:
        return base64.b64decode(text, validate=True)
    except binascii.Error:
        return None


def add_key(candidates, seen, label, key):
    if key is None or len(key) not in (16, 24, 32) or key in seen:
        return
    seen.add(key)
    candidates.append((label, key))


def add_digest_candidates(candidates, seen, label, data):
    add_key(candidates, seen, f"md5({label})", hashlib.md5(data).digest())
    add_key(candidates, seen, f"sha256({label})", hashlib.sha256(data).digest())
    add_key(candidates, seen, f"sha256({label})[:16]", hashlib.sha256(data).digest()[:16])


def build_candidates(master):
    candidates = []
    seen = set()

    raw_values = []
    for label, value in (
        ("master", master),
        ("upper(master)", master.upper()),
        ("lower(master)", master.lower()),
        ("gateway+master", GATEWAY_SN + master),
        ("master+gateway", master + GATEWAY_SN),
        ("lock+master", LOCK_SN + master),
        ("master+lock", master + LOCK_SN),
        ("mac+master", LOCK_MAC + master),
        ("master+mac", master + LOCK_MAC),
        ("user+master", USER_ID + master),
        ("master+user", master + USER_ID),
    ):
        raw_values.append((label, value.encode()))

    hex_master = maybe_hex(master)
    if hex_master is not None:
        raw_values.append(("hex(master)", hex_master))

    b64_master = maybe_base64(master)
    if b64_master is not None:
        raw_values.append(("base64(master)", b64_master))

    for label, data in raw_values:
        add_key(candidates, seen, f"raw {label}", data)
        if len(data) >= 16:
            add_key(candidates, seen, f"{label}[:16]", data[:16])
        if len(data) >= 24:
            add_key(candidates, seen, f"{label}[:24]", data[:24])
        if len(data) >= 32:
            add_key(candidates, seen, f"{label}[:32]", data[:32])
        add_digest_candidates(candidates, seen, label, data)

    return candidates


def openssl_decrypt_ecb(raw, key):
    algorithm = {
        16: "-aes-128-ecb",
        24: "-aes-192-ecb",
        32: "-aes-256-ecb",
    }[len(key)]
    result = subprocess.run(
        ["openssl", "enc", algorithm, "-d", "-nopad", "-K", key.hex()],
        input=raw,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout


def score_plaintext(plain):
    if not plain:
        return 0, []

    hits = []
    score = 0
    printable = sum(byte in b"\r\n\t" or 32 <= byte < 127 for byte in plain) / len(plain)
    zero_count = plain.count(0)

    if printable > 0.85:
        score += 30
        hits.append(f"printable={printable:.2f}")
    if zero_count > 20:
        score += 10
        hits.append(f"zeros={zero_count}")

    for needle in (b"dooropt", b"setLockBle", b"queryPartsAttr", LOCK_SN.encode(), GATEWAY_SN.encode(), b"func"):
        if needle in plain:
            score += 50
            hits.append(f"contains {needle.decode(errors='replace')}")

    # Very rough score for the 20-byte BLE frame shape used in s11:
    # enc flag in {0,1}, checksum byte, command byte, then mostly padded 16-byte body.
    if len(plain) % 20 == 0:
        frame_hits = 0
        for offset in range(0, len(plain), 20):
            frame = plain[offset : offset + 20]
            if frame[0] in (0, 1) and frame[3] != 0:
                frame_hits += 1
        if frame_hits >= 3:
            score += frame_hits * 5
            hits.append(f"ble_frame_like={frame_hits}")

    return score, hits


def main():
    parser = argparse.ArgumentParser(description="Try a locally entered master key against captured setLockBle payloads")
    parser.add_argument("log", help="MITM log containing verbose setLockBle payload_text lines")
    parser.add_argument("--top", type=int, default=10)
    args = parser.parse_args()

    payloads = load_set_lock_payloads(args.log)
    if not payloads:
        raise SystemExit(f"no setLockBle encrypt payloads found in {args.log}")

    master = getpass.getpass("Master key/PIN, hidden input: ")
    candidates = build_candidates(master)
    print(f"loaded {len(payloads)} setLockBle payload(s), testing {len(candidates)} candidate AES key(s)")

    findings = []
    for line_no, data, raw in payloads:
        for label, key in candidates:
            plain = openssl_decrypt_ecb(raw, key)
            score, hits = score_plaintext(plain)
            if score > 0:
                findings.append((score, line_no, data.get("msgId"), data.get("timestamp"), label, plain[:96].hex(), hits))

    findings.sort(reverse=True, key=lambda item: item[0])
    if not findings:
        print("no promising AES/ECB decrypt candidates found")
        print("This does not prove the key is irrelevant; derivation may need password1/password2/randomCode or non-ECB wrapping.")
        return

    print(f"top {min(args.top, len(findings))} candidate result(s):")
    for score, line_no, msg_id, timestamp, label, head_hex, hits in findings[: args.top]:
        print(
            f"score={score} line={line_no} msgId={msg_id} timestamp={timestamp} "
            f"candidate={label} hits={','.join(hits)}"
        )
        print(f"  plaintext_head_hex={head_hex}")


if __name__ == "__main__":
    main()
