"""Set up the local gateway for one lock."""

from ipaddress import IPv4Address

import probatio
from homeassistant import config_entries
from homeassistant.const import CONF_HOST

from .const import DOMAIN
from .gateway import load_connection


class PhilipsConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        errors = {}
        if user_input is not None:
            try:
                host = str(IPv4Address(user_input[CONF_HOST]))
            except ValueError:
                errors[CONF_HOST] = "invalid_host"
            else:
                try:
                    await self.hass.async_add_executor_job(load_connection, self.hass.config.path(DOMAIN))
                except (OSError, ValueError, TypeError):
                    errors["base"] = "connection_files"
                else:
                    return self.async_create_entry(title="Philips EasyKey", data={CONF_HOST: host})
        return self.async_show_form(
            step_id="user", data_schema=probatio.Schema({probatio.Required(CONF_HOST): str}), errors=errors,
        )
