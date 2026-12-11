"""Base for the two push-based readings belonging to the lock."""

from homeassistant.core import callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity import Entity

from .const import DOMAIN


class PhilipsEntity(Entity):
    _attr_has_entity_name = True
    _attr_should_poll = False

    def __init__(self, entry, suffix):
        self.gateway = entry.runtime_data
        self.signal = entry.entry_id
        serial = self.gateway.profile.lock_sn
        self._attr_unique_id = f"{serial}_{suffix}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, serial)}, name="Philips EasyKey",
            manufacturer="Philips", model="DDL610-5HBS",
        )

    @property
    def available(self):
        return self.gateway.reading.available

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        self.async_on_remove(async_dispatcher_connect(self.hass, self.signal, self._updated))

    @callback
    def _updated(self):
        self.async_write_ha_state()
