"""Private configuration shared by the integration and its add-on."""

import base64
from ipaddress import IPv4Address
import json
from pathlib import Path
import secrets
import ssl
from tempfile import NamedTemporaryFile


PROFILE_FIELDS = ("gateway_sn", "lock_sn", "model", "mac", "user_id")
SETUP_FILE = "addon.json"
CERTIFICATE = Path(__file__).with_name("mqtt.crt")


class SetupError(ValueError):
    def __init__(self, field, reason):
        super().__init__(reason)
        self.field = field


def load_addon_setup(directory):
    try:
        with (Path(directory) / SETUP_FILE).open(encoding="utf-8") as file:
            return json.load(file)
    except FileNotFoundError:
        return None


def tls_from_key(value):
    if "-----BEGIN " in value:
        key = value.replace("\\n", "\n").encode("ascii")
    else:
        key = base64.b64decode("".join(value.split()), validate=True)
    with NamedTemporaryFile() as file:
        file.write(key)
        file.flush()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERTIFICATE, file.name, password=b"")
    return context


def save_addon_setup(directory, values, previous=None):
    fields = (*PROFILE_FIELDS, "gateway_host", "gateway_key", "tls_private_key")
    setup = {field: values.get(field, "").strip() for field in fields}
    previous = previous or {}
    for field in ("gateway_key", "tls_private_key"):
        setup[field] = setup[field] or previous.get(field, "")
    for field in PROFILE_FIELDS:
        if not setup[field]:
            raise SetupError(field, "required_value")
    try:
        setup["gateway_host"] = str(IPv4Address(setup["gateway_host"]))
    except ValueError:
        raise SetupError("gateway_host", "invalid_host") from None
    try:
        if len(bytes.fromhex(setup["gateway_key"])) != 16:
            raise ValueError
    except ValueError:
        raise SetupError("gateway_key", "invalid_gateway_key") from None
    try:
        tls_from_key(setup["tls_private_key"])
    except (OSError, ValueError):
        raise SetupError("tls_private_key", "invalid_tls_key") from None

    if values.get("enable_unlock"):
        setup["control_key"] = previous.get("control_key") or secrets.token_hex(32)
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as file:
        temp = Path(file.name)
        try:
            json.dump(setup, file)
            file.close()
            temp.replace(directory / SETUP_FILE)
        finally:
            temp.unlink(missing_ok=True)
