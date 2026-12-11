"""Set up the local gateway for one lock."""

from ipaddress import IPv4Address
import secrets

import probatio
from homeassistant import config_entries
from homeassistant.const import CONF_HOST
from homeassistant.core import callback
from homeassistant.helpers.selector import TextSelector, TextSelectorConfig, TextSelectorType

from .const import CONF_CONTROL_KEY, CONF_LOCK_SN, CONF_USE_ADDON, DOMAIN
from .control import decode_control_key
from .gateway import load_connection


CONTROL_KEY_SELECTOR = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def addon_options(user_input, errors):
    lock_sn = user_input[CONF_LOCK_SN].strip()
    if not lock_sn:
        errors[CONF_LOCK_SN] = "invalid_serial"
    key = user_input.get(CONF_CONTROL_KEY, "").strip()
    if key:
        try:
            decode_control_key(key)
        except ValueError:
            errors[CONF_CONTROL_KEY] = "invalid_control_key"
    return {CONF_USE_ADDON: True, CONF_LOCK_SN: lock_sn, CONF_CONTROL_KEY: key}


class PhilipsConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return PhilipsOptionsFlow()

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        return self.async_show_menu(step_id="user", menu_options=["addon", "direct"])

    async def async_step_addon(self, user_input=None):
        errors = {}
        if user_input is not None:
            options = addon_options(user_input, errors)
            if not errors:
                return self.async_create_entry(title="Philips EasyKey", data={}, options=options)
        return self.async_show_form(
            step_id="addon", errors=errors,
            data_schema=self.add_suggested_values_to_schema(
                probatio.Schema({
                    probatio.Required(CONF_LOCK_SN): str,
                    probatio.Optional(CONF_CONTROL_KEY): CONTROL_KEY_SELECTOR,
                }),
                {CONF_CONTROL_KEY: secrets.token_hex(32)} if user_input is None else user_input,
            ),
        )

    async def async_step_direct(self, user_input=None):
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
            step_id="direct", data_schema=probatio.Schema({probatio.Required(CONF_HOST): str}), errors=errors,
        )


class PhilipsOptionsFlow(config_entries.OptionsFlowWithReload):
    async def async_step_init(self, user_input=None):
        if CONF_HOST not in self.config_entry.data:
            return await self.async_step_addon(user_input)
        if user_input is not None:
            return self.async_create_entry(data=user_input)
        schema = probatio.Schema(
            {probatio.Required(CONF_USE_ADDON, default=False): bool}
        )
        return self.async_show_form(
            step_id="init",
            data_schema=self.add_suggested_values_to_schema(schema, self.config_entry.options),
        )

    async def async_step_addon(self, user_input=None):
        errors = {}
        options = self.config_entry.options
        if user_input is not None:
            updated = addon_options(user_input, errors)
            if not errors:
                updated[CONF_CONTROL_KEY] = updated[CONF_CONTROL_KEY] or options.get(CONF_CONTROL_KEY, "")
                return self.async_create_entry(data=updated)
        return self.async_show_form(
            step_id="addon", errors=errors,
            data_schema=probatio.Schema({
                probatio.Required(CONF_LOCK_SN, default=options[CONF_LOCK_SN]): str,
                probatio.Optional(CONF_CONTROL_KEY): CONTROL_KEY_SELECTOR,
            }),
        )
