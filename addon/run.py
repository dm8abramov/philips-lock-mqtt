"""Connect the enrolled gateway to Home Assistant."""

import asyncio
from ipaddress import IPv4Address
import json
import logging
from pathlib import Path
import signal

from philips_easykey.addon_status import STATUS_PATH, write_status
from philips_easykey.const import DOMAIN, PORT
from philips_easykey.control import SOCKET_PATH, start_control_server
from philips_easykey.gateway import Gateway, Reading
from paired_gateway import PairedGateway
from settings import load_settings

KEY_PATH = Path("/config/gateway.key")


async def main():
    try:
        options = json.loads(Path("/data/options.json").read_text())
        host = str(IPv4Address(options["gateway_host"]))
    except (OSError, KeyError, TypeError, ValueError):
        raise SystemExit("Set gateway_host to the IPv4 address of the Philips DDL205") from None

    if options.get("log_level") == "debug":
        logging.getLogger("philips_easykey.gateway").setLevel(logging.DEBUG)
    directory = Path("/ha-config") / DOMAIN
    try:
        profile, context, key, control_key = load_settings(options, directory, KEY_PATH)
    except (OSError, ValueError, TypeError):
        raise SystemExit("Check the device profile, TLS certificate and keys in the add-on configuration") from None
    gateway = PairedGateway(profile, host, key) if key else Gateway(profile, host, lambda _: None)
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stopped.set)

    STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)
    write_status(STATUS_PATH, Reading())
    control_server = None
    try:
        await gateway.start(context, PORT)
        if control_key is not None:
            control_server = await start_control_server(SOCKET_PATH, control_key, gateway.unlock)
        while not stopped.is_set():
            write_status(STATUS_PATH, gateway.reading)
            try:
                await asyncio.wait_for(stopped.wait(), 3)
            except TimeoutError:
                pass
    finally:
        if control_server is not None:
            control_server.close()
        await gateway.stop()
        if control_server is not None:
            await control_server.wait_closed()
        write_status(STATUS_PATH, Reading())


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    asyncio.run(main())
