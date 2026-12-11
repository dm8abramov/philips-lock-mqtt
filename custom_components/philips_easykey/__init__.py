"""Connect Home Assistant entities to the Philips EasyKey add-on."""

from .addon_status import AddonGateway
from .configuration import load_addon_setup
from .const import CONF_CONTROL_KEY, CONF_LOCK_SN, DOMAIN, PLATFORMS
from .control import decode_control_key, load_control_key
from .gateway import load_profile


async def async_setup_entry(hass, entry):
    from homeassistant.const import EVENT_HOMEASSISTANT_STOP
    from homeassistant.exceptions import ConfigEntryNotReady
    from homeassistant.helpers.dispatcher import async_dispatcher_send

    def on_update(_reading):
        async_dispatcher_send(hass, entry.entry_id)

    directory = hass.config.path(DOMAIN)
    try:
        setup = await hass.async_add_executor_job(load_addon_setup, directory)
        if setup is not None:
            lock_sn = setup["lock_sn"]
            control_key = decode_control_key(setup[CONF_CONTROL_KEY]) if setup.get(CONF_CONTROL_KEY) else None
        elif lock_sn := entry.options.get(CONF_LOCK_SN):
            control_key = decode_control_key(value) if (value := entry.options.get(CONF_CONTROL_KEY)) else None
        else:
            profile = await hass.async_add_executor_job(load_profile, directory)
            lock_sn = profile.lock_sn
            control_key = await hass.async_add_executor_job(load_control_key, directory)
        gateway = AddonGateway(hass, lock_sn, on_update, control_key)
        await gateway.start()
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise ConfigEntryNotReady(f"Philips gateway setup failed: {exc}") from exc

    async def on_stop(_event):
        await gateway.stop()

    entry.runtime_data = gateway
    cancel_stop = hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, on_stop)
    entry.async_on_unload(cancel_stop)
    try:
        await hass.config_entries.async_forward_entry_setups(entry, entry_platforms(entry))
    except BaseException:
        cancel_stop()
        await gateway.stop()
        raise
    return True


async def async_unload_entry(hass, entry):
    if await hass.config_entries.async_unload_platforms(entry, entry_platforms(entry)):
        await entry.runtime_data.stop()
        return True
    return False


def entry_platforms(entry):
    gateway = entry.runtime_data
    if gateway.can_unlock:
        return (*PLATFORMS, "lock")
    return PLATFORMS
