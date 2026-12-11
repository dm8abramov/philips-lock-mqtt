"""Configure the gateway and the add-on in one Home Assistant form."""

import time

import probatio
from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers.selector import TextSelector, TextSelectorConfig, TextSelectorType

from .configuration import PROFILE_FIELDS, SetupError, load_addon_setup, save_addon_setup
from .const import DOMAIN


PASSWORD = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))
PEM = TextSelector(TextSelectorConfig(multiline=True))


def setup_form(flow, step_id, user_input, previous, errors):
    key_field = probatio.Optional if previous else probatio.Required
    schema = probatio.Schema({
        probatio.Required("gateway_host"): str,
        **{probatio.Required(field): str for field in PROFILE_FIELDS},
        key_field("gateway_key"): PASSWORD,
        key_field("tls_private_key"): PEM,
        probatio.Optional("enable_unlock", default=bool(previous and previous.get("control_key"))): bool,
    })
    values = user_input if user_input is not None else (previous or {})
    suggested = {field: values[field] for field in ("gateway_host", *PROFILE_FIELDS, "enable_unlock") if field in values}
    return flow.async_show_form(
        step_id=step_id,
        data_schema=flow.add_suggested_values_to_schema(schema, suggested),
        errors=errors,
    )


async def save_setup(hass, user_input, previous=None):
    try:
        await hass.async_add_executor_job(
            save_addon_setup, hass.config.path(DOMAIN), user_input, previous
        )
    except SetupError as exc:
        return {exc.field: str(exc)}
    except OSError:
        return {"base": "save_failed"}
    return {}


class PhilipsConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return PhilipsOptionsFlow()

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        errors = {}
        if user_input is not None:
            errors = await save_setup(self.hass, user_input)
            if not errors:
                return self.async_create_entry(title="Philips EasyKey", data={})
        return setup_form(self, "user", user_input, None, errors)


class PhilipsOptionsFlow(config_entries.OptionsFlowWithReload):
    async def async_step_init(self, user_input=None):
        previous = await self.hass.async_add_executor_job(load_addon_setup, self.hass.config.path(DOMAIN))
        errors = {}
        if user_input is not None:
            errors = await save_setup(self.hass, user_input, previous)
            if not errors:
                return self.async_create_entry(data={"setup_updated_at": time.time()})
        return setup_form(self, "init", user_input, previous, errors)
