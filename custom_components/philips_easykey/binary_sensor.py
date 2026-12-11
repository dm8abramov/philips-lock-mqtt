"""Physical lock position. In HA a lock-class binary sensor is on when unlocked."""

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity

from .entity import PhilipsEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([LockPosition(entry, "position")])


class LockPosition(PhilipsEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.LOCK
    _attr_translation_key = "position"

    @property
    def is_on(self):
        return self.gateway.reading.unlocked
