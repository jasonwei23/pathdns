"""Keep only the most recent PathDNS query snapshot in Home Assistant."""

import asyncio
import json
import logging

import aiohttp
import voluptuous as vol

from homeassistant.components.sensor import PLATFORM_SCHEMA, SensorEntity
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession

_LOGGER = logging.getLogger(__name__)
PLATFORM_SCHEMA = PLATFORM_SCHEMA.extend(
    {
        vol.Required("url"): cv.url,
        vol.Required("authorization"): cv.string,
        vol.Optional("limit", default=50): vol.All(vol.Coerce(int), vol.Range(min=1, max=100)),
    }
)


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    """Set up a single local PathDNS stream."""
    async_add_entities([RecentQueries(config)])


class RecentQueries(SensorEntity):
    """Expose the row count as state and the rows as an attribute."""

    _attr_name = "PathDNS Recent Queries"
    _attr_unique_id = "pathdns_recent_queries"
    _attr_icon = "mdi:dns"
    _attr_should_poll = False
    _attr_available = False
    _unrecorded_attributes = frozenset({"queries"})

    def __init__(self, config):
        self._url = config["url"].rstrip("/") + "/api/querylog/stream"
        self._headers = {"Authorization": config["authorization"]}
        self._limit = config["limit"]

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        task = self.hass.async_create_background_task(
            self._listen(), "PathDNS query stream", eager_start=False
        )
        self.async_on_remove(task.cancel)

    async def _listen(self):
        session = async_get_clientsession(self.hass)
        timeout = aiohttp.ClientTimeout(total=None, connect=10, sock_read=40)
        delay = 1
        while True:
            try:
                async with session.get(
                    self._url,
                    params={"limit": self._limit},
                    headers=self._headers,
                    allow_redirects=False,
                    timeout=timeout,
                ) as response:
                    if response.status != 200 or response.content_type != "text/event-stream":
                        raise ValueError(f"Unexpected stream response (HTTP {response.status})")
                    # PathDNS sends one JSON line per event and idle comment lines.
                    async for line in response.content:
                        if not line.startswith(b"data:"):
                            continue
                        rows = json.loads(line[5:])["queries"]
                        if not isinstance(rows, list) or len(rows) > self._limit:
                            raise ValueError("Invalid query snapshot")
                        self._attr_extra_state_attributes = {"queries": rows}
                        self._attr_native_value = len(rows)
                        self._attr_available = True
                        self.async_write_ha_state()
                        delay = 1
            except (aiohttp.ClientError, TimeoutError, ValueError, KeyError, TypeError) as err:
                if delay == 1:
                    _LOGGER.warning("PathDNS stream unavailable (%s), retrying", type(err).__name__)
            if self._attr_available:
                self._attr_available = False
                self._attr_extra_state_attributes = {}
                self.async_write_ha_state()
            await asyncio.sleep(delay)
            delay = min(30, delay * 2)
