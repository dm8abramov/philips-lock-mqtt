"""Load the broker configuration from Supervisor options or existing files."""

from ipaddress import IPv4Address

from philips_easykey.configuration import PROFILE_FIELDS, load_addon_setup, tls_from_key
from philips_easykey.control import decode_control_key, load_control_key
from philips_easykey.gateway import Profile, load_connection


UI_CONNECTION_FIELDS = (*PROFILE_FIELDS, "tls_private_key")


def load_settings(options, directory, gateway_key_path):
    managed = load_addon_setup(directory)
    if managed is not None:
        options = managed
    host = str(IPv4Address(options["gateway_host"]))
    if any(options.get(field) for field in UI_CONNECTION_FIELDS):
        if not all(isinstance(options.get(field), str) and options[field].strip() for field in UI_CONNECTION_FIELDS):
            raise ValueError("Fill in the full device profile and the TLS private key")
        profile = Profile(**{field: options[field].strip() for field in PROFILE_FIELDS})
        context = tls_from_key(options["tls_private_key"])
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
    elif managed is None:
        control_key = load_control_key(directory) if key else None
    else:
        control_key = None
    return host, profile, context, key, control_key
