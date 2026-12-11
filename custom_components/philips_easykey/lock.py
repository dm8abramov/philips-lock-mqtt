"""The lock entity provides an explicit unlock action and reports live state."""

from homeassistant.components.lock import LockEntity
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError

from .const import DOMAIN
from .control import ControlError
from .entity import PhilipsEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([PhilipsLock(entry, "lock")])


class PhilipsLock(PhilipsEntity, LockEntity):
    _attr_name = None

    @property
    def available(self):
        return super().available and self.is_locked is not None

    @property
    def is_locked(self):
        unlocked = self.gateway.reading.unlocked
        return None if unlocked is None else not unlocked

    async def async_lock(self, **kwargs):
        raise ServiceValidationError(translation_domain=DOMAIN, translation_key="lock_unsupported")

    async def async_unlock(self, **kwargs):
        try:
            await self.gateway.unlock()
        except ControlError as exc:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key=f"unlock_{exc}") from None
