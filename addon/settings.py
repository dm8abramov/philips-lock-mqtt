"""Load the broker configuration from Supervisor options or existing files."""

import base64
from pathlib import Path
from tempfile import TemporaryDirectory

from philips_easykey.control import decode_control_key, load_control_key
from philips_easykey.gateway import Profile, load_connection, load_tls


PROFILE_FIELDS = ("gateway_sn", "lock_sn", "model", "mac", "user_id")
UI_CONNECTION_FIELDS = (*PROFILE_FIELDS, "tls_private_key")
CERTIFICATE = Path(__file__).with_name("mqtt.crt")


def pem(value):
    if "-----BEGIN " in value:
        return value.replace("\\n", "\n").encode("ascii")
    return base64.b64decode("".join(value.split()), validate=True)


def load_settings(options, directory, gateway_key_path):
    if any(options.get(field) for field in UI_CONNECTION_FIELDS):
        if not all(isinstance(options.get(field), str) and options[field].strip() for field in UI_CONNECTION_FIELDS):
            raise ValueError("Fill in the full device profile and the TLS private key")
        profile = Profile(**{field: options[field].strip() for field in PROFILE_FIELDS})
        with TemporaryDirectory() as temporary:
            path = Path(temporary)
            (path / "mqtt.crt").write_bytes(CERTIFICATE.read_bytes())
            (path / "mqtt.key").write_bytes(pem(options["tls_private_key"]))
            context = load_tls(path)
    else:
        profile, context = load_connection(directory)

    if value := options.get("gateway_key"):
        key = bytes.fromhex(value)
    else:
        try:
            key = gateway_key_path.read_bytes()
        except FileNotFoundError:
            key = None
    if key is not None and len(key) != 16:
        raise ValueError("The gateway key must contain 16 bytes")

    if value := options.get("control_key"):
        if key is None:
            raise ValueError("Unlocking requires the enrolled gateway key")
        control_key = decode_control_key(value)
    else:
        control_key = load_control_key(directory) if key else None
    return profile, context, key, control_key
