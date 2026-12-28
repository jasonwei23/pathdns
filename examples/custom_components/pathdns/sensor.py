"""PathDNS live query window and aggregate statistics sensors."""

import asyncio
import json
import logging
import math
import socket
from collections import deque
from datetime import UTC, datetime, timedelta
from itertools import islice

import aiohttp
import voluptuous as vol

from homeassistant.components.sensor import (
    PLATFORM_SCHEMA,
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.event import async_track_state_change_event
from homeassistant.helpers.update_coordinator import (
    CoordinatorEntity,
    DataUpdateCoordinator,
    UpdateFailed,
)

_LOGGER = logging.getLogger(__name__)
PLATFORM_SCHEMA = PLATFORM_SCHEMA.extend(
    {
        vol.Required("url"): cv.url,
        vol.Required("authorization"): cv.string,
        vol.Optional("limit", default=1000): vol.All(vol.Coerce(int), vol.Range(min=1, max=10000)),
        vol.Optional("page_size", default=50): vol.All(vol.Coerce(int), vol.Range(min=1, max=100)),
        vol.Optional("page_entity"): cv.entity_id,
        vol.Optional("stats", default=True): cv.boolean,
        vol.Optional("stats_interval", default=30): vol.All(vol.Coerce(int), vol.Range(min=5, max=300)),
    }
)

_STATS_DEFINITIONS = (
    {
        "name": "PathDNS Queries",
        "unique_id": "pathdns_queries_total",
        "key": "queries_total",
        "unit": "queries",
        "state_class": SensorStateClass.TOTAL_INCREASING,
        "kind": "int",
    },
    {
        "name": "PathDNS Filtered",
        "unique_id": "pathdns_filtered",
        "key": "filtered",
        "unit": "queries",
        "state_class": SensorStateClass.TOTAL_INCREASING,
        "kind": "int",
    },
    {
        "name": "PathDNS Cache Hits",
        "unique_id": "pathdns_cache_hits",
        "key": "cache_hits",
        "unit": "queries",
        "state_class": SensorStateClass.TOTAL_INCREASING,
        "kind": "int",
    },
    {
        "name": "PathDNS Fresh Cache Hits",
        "unique_id": "pathdns_cache_fresh_hits",
        "key": "cache_fresh_hits",
        "unit": "queries",
        "state_class": SensorStateClass.TOTAL_INCREASING,
        "kind": "int",
    },
    {
        "name": "PathDNS Stale Cache Hits",
        "unique_id": "pathdns_cache_stale_hits",
        "key": "cache_stale_hits",
        "unit": "queries",
        "state_class": SensorStateClass.TOTAL_INCREASING,
        "kind": "int",
    },
    {
        "name": "PathDNS Prefetch Successes",
        "unique_id": "pathdns_prefetch_successes",
        "key": "prefetch_successes",
        "unit": "refreshes",
        "state_class": SensorStateClass.TOTAL_INCREASING,
        "kind": "int",
    },
    {
        "name": "PathDNS Prefetch Failures",
        "unique_id": "pathdns_prefetch_failures",
        "key": "prefetch_failures",
        "unit": "refreshes",
        "state_class": SensorStateClass.TOTAL_INCREASING,
        "kind": "int",
    },
    {
        "name": "PathDNS Cache Hit Rate",
        "unique_id": "pathdns_cache_hit_rate",
        "key": "cache_hit_rate_pct",
        "unit": "%",
        "state_class": SensorStateClass.MEASUREMENT,
        "kind": "round2",
        "precision": 2,
    },
    {
        "name": "PathDNS QPS",
        "unique_id": "pathdns_qps",
        "key": "qps_now",
        "unit": "queries/s",
        "state_class": SensorStateClass.MEASUREMENT,
        "kind": "number",
    },
    {
        "name": "PathDNS Average Resolution Time",
        "unique_id": "pathdns_avg_resolution",
        "key": "avg_resolution_us",
        "unit": "ms",
        "device_class": SensorDeviceClass.DURATION,
        "state_class": SensorStateClass.MEASUREMENT,
        "kind": "ms",
        "precision": 3,
    },
    {
        "name": "PathDNS Upstream Errors",
        "unique_id": "pathdns_upstream_errors",
        "key": "upstream_err",
        "unit": "errors",
        "state_class": SensorStateClass.TOTAL_INCREASING,
        "kind": "int",
    },
)


class PathDNSStatsCoordinator(DataUpdateCoordinator):
    """Fetch PathDNS aggregate counters from the local HTTP API."""

    def __init__(self, hass, config):
        super().__init__(
            hass,
            _LOGGER,
            config_entry=None,
            name="PathDNS stats",
            update_interval=timedelta(seconds=config["stats_interval"]),
        )
        self._url = config["url"].rstrip("/") + "/api/stats"
        self._headers = {"Authorization": config["authorization"]}

    async def _async_update_data(self):
        session = async_get_clientsession(self.hass)
        try:
            async with session.get(
                self._url,
                headers=self._headers,
                timeout=aiohttp.ClientTimeout(total=5),
                allow_redirects=False,
            ) as response:
                if response.status != 200:
                    raise UpdateFailed(f"Unexpected stats response (HTTP {response.status})")
                data = await response.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            raise UpdateFailed(f"PathDNS stats unavailable ({type(err).__name__})") from err
        if not isinstance(data, dict):
            raise UpdateFailed("Invalid PathDNS stats payload")
        return data


class PathDNSStatSensor(CoordinatorEntity, SensorEntity):
    """Expose one aggregate value from the PathDNS stats coordinator."""

    _attr_should_poll = False

    def __init__(self, coordinator, spec):
        super().__init__(coordinator)
        self._spec = spec
        self._attr_name = spec["name"]
        self._attr_unique_id = spec["unique_id"]
        self._attr_native_unit_of_measurement = spec["unit"]
        self._attr_state_class = spec["state_class"]
        if (device_class := spec.get("device_class")) is not None:
            self._attr_device_class = device_class
        if (precision := spec.get("precision")) is not None:
            self._attr_suggested_display_precision = precision

    def _read_value(self):
        data = self.coordinator.data or {}
        raw = data.get(self._spec["key"])
        if raw is None or isinstance(raw, bool):
            return None
        try:
            number = float(raw)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(number):
            return None
        kind = self._spec["kind"]
        if kind == "int":
            return int(number) if number.is_integer() else number
        if kind == "round2":
            return round(number, 2)
        if kind == "ms":
            return round(number / 1000, 3)
        return number

    @property
    def native_value(self):
        return self._read_value()

    @property
    def available(self):
        return super().available and self._read_value() is not None


async def async_setup_platform(hass, config, async_add_entities, discovery_info=None):
    """Set up the live PathDNS stream and its aggregate stats sensors."""
    entities = [RecentQueries(config)]
    if config.get("stats", True):
        coordinator = PathDNSStatsCoordinator(hass, config)
        await coordinator.async_refresh()
        entities.extend(PathDNSStatSensor(coordinator, spec) for spec in _STATS_DEFINITIONS)
    async_add_entities(entities)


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
        timeout = aiohttp.ClientTimeout(total=None, connect=10)
        delay = 1
        while True:
            try:
                async with asyncio.timeout(40) as deadline, session.get(
                    self._url,
                    params=params,
                    headers=self._headers,
                    allow_redirects=False,
                    timeout=timeout,
                ) as response:
                    if response.status != 200 or response.content_type != "application/x-ndjson":
                        raise ValueError(f"Unexpected stream response (HTTP {response.status})")
                    try:
                        _enable_keepalive(response)
                    except OSError:
                        _LOGGER.warning("TCP keepalive unavailable, idle disconnect detection may be delayed")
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
