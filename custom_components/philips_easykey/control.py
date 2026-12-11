"""Authenticated, local-only control channel between Core and the add-on."""

import asyncio
import hmac
from pathlib import Path
import secrets
import stat


SOCKET_PATH = Path("/share/philips_easykey/control.sock")
CONTROL_KEY_NAME = "control.key"
REPLY_CODES = {b"ok", b"unavailable", b"busy", b"rejected", b"unknown"}


class ControlError(Exception):
    """Local or gateway error reported without credentials or raw payloads."""


def load_control_key(directory):
    try:
        key = (Path(directory) / CONTROL_KEY_NAME).read_bytes()
    except FileNotFoundError:
        return None
    if len(key) != 32:
        raise ValueError("Invalid Philips EasyKey control key")
    return key


def decode_control_key(value):
    key = bytes.fromhex(value)
    if len(key) != 32:
        raise ValueError("Invalid Philips EasyKey control key")
    return key


def proof(key, challenge, message):
    return hmac.digest(key, b"philips-easykey/" + challenge + b"/" + message, "sha256").hex().encode()


async def close_stream(writer):
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass


async def request_unlock(path, key):
    sent = False
    try:
        async with asyncio.timeout(25):
            reader, writer = await asyncio.open_unix_connection(str(path), limit=256)
            try:
                challenge = (await reader.readline()).strip()
                if len(challenge) != 64 or len(bytes.fromhex(challenge.decode("ascii"))) != 32:
                    raise ControlError("unavailable")
                writer.write(proof(key, challenge, b"unlock") + b"\n")
                sent = True
                await writer.drain()
                reply, separator, mac = (await reader.readline()).strip().partition(b" ")
                if not separator or reply not in REPLY_CODES or not hmac.compare_digest(
                    mac, proof(key, challenge, b"reply/" + reply)
                ):
                    raise ControlError("unknown")
                if reply != b"ok":
                    raise ControlError(reply.decode("ascii"))
            finally:
                await close_stream(writer)
    except (OSError, ValueError):
        raise ControlError("unknown" if sent else "unavailable") from None


async def start_control_server(path, key, unlock):
    async def handle(reader, writer):
        try:
            challenge = secrets.token_hex(32).encode()
            async with asyncio.timeout(3):
                writer.write(challenge + b"\n")
                await writer.drain()
                supplied = (await reader.readline()).strip()
            if not hmac.compare_digest(supplied, proof(key, challenge, b"unlock")):
                return
            try:
                await unlock()
            except ControlError as exc:
                reply = str(exc).encode("ascii")
            else:
                reply = b"ok"
            writer.write(reply + b" " + proof(key, challenge, b"reply/" + reply) + b"\n")
            await writer.drain()
        except (OSError, ValueError):
            pass
        finally:
            await close_stream(writer)

    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(mode):
            raise OSError("Philips control path exists and is not a socket")
        path.unlink()
    server = await asyncio.start_unix_server(handle, path, limit=256, start_serving=False)
    try:
        path.chmod(0o600)
        await server.start_serving()
    except BaseException:
        server.close()
        await server.wait_closed()
        raise
    return server
