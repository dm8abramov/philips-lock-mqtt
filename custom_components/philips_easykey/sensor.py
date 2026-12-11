"""Battery level from lock telemetry."""

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity, SensorStateClass
from homeassistant.const import PERCENTAGE, EntityCategory

from .entity import PhilipsEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([LockBattery(entry, "battery")])


class LockBattery(PhilipsEntity, SensorEntity):
    _attr_device_class = SensorDeviceClass.BATTERY
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_translation_key = "battery"

    @property
    def native_value(self):
        return self.gateway.reading.battery
