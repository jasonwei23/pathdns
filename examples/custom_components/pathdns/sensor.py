"""Maintain a bounded query window and publish only the selected page."""

import asyncio
import json
import logging
import socket
from collections import deque
from datetime import UTC, datetime
from itertools import islice

import aiohttp
import voluptuous as vol

from homeassistant.components.sensor import PLATFORM_SCHEMA, SensorEntity
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.event import async_track_state_change_event

_LOGGER = logging.getLogger(__name__)
PLATFORM_SCHEMA = PLATFORM_SCHEMA.extend(
    {
        vol.Required("url"): cv.url,
        vol.Required("authorization"): cv.string,
        vol.Optional("limit", default=1000): vol.All(vol.Coerce(int), vol.Range(min=1, max=10000)),
        vol.Optional("page_size", default=50): vol.All(vol.Coerce(int), vol.Range(min=1, max=100)),
        vol.Optional("server_heartbeat", default=False): cv.boolean,
        vol.Optional("page_entity"): cv.entity_id,
    }
)


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    """Set up a single local PathDNS stream."""
    async_add_entities([RecentQueries(config)])


def _enable_keepalive(response):
    """Tune only this long-lived connection, leaving HA's shared session alone."""
    conn = response.connection
    transport = conn.transport if conn else None
    sock = transport.get_extra_info("socket") if transport else None
    if sock is None:
        raise OSError("Stream socket unavailable")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for option, value in (("TCP_KEEPIDLE", 15), ("TCP_KEEPINTVL", 5), ("TCP_KEEPCNT", 3)):
        if (key := getattr(socket, option, None)) is not None:
            sock.setsockopt(socket.IPPROTO_TCP, key, value)


class RecentQueries(SensorEntity):
    """Expose the window size as state and the selected page as an attribute."""

    _attr_name = "PathDNS Recent Queries"
    _attr_unique_id = "pathdns_recent_queries"
    _attr_icon = "mdi:dns"
    _attr_should_poll = False
    _attr_available = False
    _unrecorded_attributes = frozenset({"queries"})

    def __init__(self, config):
        self._url = config["url"].rstrip("/") + "/api/querylog/changes"
        self._headers = {"Authorization": config["authorization"]}
        self._limit = config["limit"]
        self._server_heartbeat = config["server_heartbeat"]
        self._rows = deque(maxlen=self._limit)
        self._page_size = config["page_size"]
        self._page_entity = config.get("page_entity")

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        if self._page_entity:
            self.async_on_remove(
                async_track_state_change_event(self.hass, [self._page_entity], self._publish)
            )
        task = self.hass.async_create_background_task(
            self._listen(), "PathDNS query stream", eager_start=False
        )
        self.async_on_remove(task.cancel)

    @callback
    def _publish(self, event=None):
        if not self._attr_available:
            return
        count = len(self._rows)
        pages = max(1, (count + self._page_size - 1) // self._page_size)
        state = self.hass.states.get(self._page_entity) if self._page_entity else None
        try:
            page = min(pages, max(1, int(float(state.state)))) if state else 1
        except (ValueError, OverflowError):
            page = 1
        start = (page - 1) * self._page_size
        visible = []
        for row in islice(reversed(self._rows), start, start + self._page_size):
            record = row.copy()
            ts = record.pop("unix_micros")
            seconds, micros = divmod(ts, 1_000_000)
            record["time"] = datetime.fromtimestamp(seconds, UTC).replace(microsecond=micros).isoformat()
            visible.append(record)
        self._attr_extra_state_attributes = {
            "queries": visible, "page": page, "pages": pages, "page_size": self._page_size
        }
        self._attr_native_value = count
        self.async_write_ha_state()

    async def _receive(self, response, deadline):
        # Stage chunks so page changes never expose half of a reset.
        pending = []
        reset = False
        async for line in response.content:
            batch = json.loads(line)
            if batch == {}:
                continue
            if batch["reset"]:
                pending.clear()
                reset = True
            rows = batch["queries"]
            size = batch["size"]
            if (
                not isinstance(rows, list)
                or len(pending) + len(rows) > size
                or size > self._limit
            ):
                raise ValueError("Invalid query window")
            pending.extend(rows)
            if batch["more"]:
                await asyncio.sleep(0)
                continue
            if reset:
                self._rows.clear()
            self._rows.extend(pending)
            pending.clear()
            reset = False
            while len(self._rows) > size:
                self._rows.popleft()
            if len(self._rows) != size:
                raise ValueError("Incomplete query window")
            # The initial sync has a deadline. Silence between updates is normal.
            if not self._attr_available:
                deadline.reschedule(None)
            self._attr_available = True
            self._publish()

    async def _listen(self):
        session = async_get_clientsession(self.hass)
        params = {"limit": self._limit}
        if not self._server_heartbeat:
            params["heartbeat"] = 0
        delay = 1
        while True:
            try:
                timeout = aiohttp.ClientTimeout(
                    total=None, connect=10, sock_read=40 if self._server_heartbeat else None
                )
                async with asyncio.timeout(40) as deadline, session.get(
                    self._url,
                    params=params,
                    headers=self._headers,
                    allow_redirects=False,
                    timeout=timeout,
                ) as response:
                    if response.status != 200 or response.content_type != "application/x-ndjson":
                        raise ValueError(f"Unexpected stream response (HTTP {response.status})")
                    if not self._server_heartbeat:
                        try:
                            _enable_keepalive(response)
                        except OSError:
                            _LOGGER.warning("TCP keepalive unavailable, using server heartbeats")
                            self._server_heartbeat = True
                            params.pop("heartbeat")
                            continue
                    await self._receive(response, deadline)
            except (aiohttp.ClientError, TimeoutError, ValueError, KeyError, TypeError) as err:
                if delay == 1:
                    _LOGGER.warning("PathDNS stream unavailable (%s), retrying", type(err).__name__)
            if self._attr_available:
                delay = 1
                self._rows.clear()
                self._attr_available = False
                self._attr_extra_state_attributes = {}
                self.async_write_ha_state()
            await asyncio.sleep(delay)
            delay = min(30, delay * 2)
