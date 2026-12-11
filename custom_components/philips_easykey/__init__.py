"""Direct local telemetry for a Philips EasyKey lock."""

from .const import DOMAIN, PLATFORMS, PORT
from .gateway import Gateway, load_connection


async def async_setup_entry(hass, entry):
    from homeassistant.const import EVENT_HOMEASSISTANT_STOP
    from homeassistant.exceptions import ConfigEntryNotReady
    from homeassistant.helpers.dispatcher import async_dispatcher_send

    try:
        profile, context = await hass.async_add_executor_job(
            load_connection, hass.config.path(DOMAIN)
        )
        gateway = Gateway(profile, entry.data["host"], lambda _: async_dispatcher_send(hass, entry.entry_id))
        await gateway.start(context, PORT)
    except (OSError, ValueError, TypeError) as exc:
        raise ConfigEntryNotReady(f"Philips gateway setup failed: {exc}") from exc

    async def on_stop(_event):
        await gateway.stop()

    entry.runtime_data = gateway
    cancel_stop = hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, on_stop)
    entry.async_on_unload(cancel_stop)
    try:
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    except BaseException:
        cancel_stop()
        await gateway.stop()
        raise
    return True


async def async_unload_entry(hass, entry):
    if await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        await entry.runtime_data.stop()
        return True
    return False
