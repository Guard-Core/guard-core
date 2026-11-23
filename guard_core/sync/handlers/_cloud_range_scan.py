import ipaddress
import logging
from typing import TYPE_CHECKING

from guard_core.sync.handlers._cloud_range_index import NetworkIndex

_NO_CARVE_OUTS: frozenset[str] = frozenset()
# Each network scanned costs about 30 opcodes and the index lookup a fixed amount, so
# the scan wins only up to 2 networks; 441ad1fb always used the index, and a scan of
# 6 to 8 networks with the parsed-IP cache cold cost more than it (-76 opcodes of
# margin at 8 on 3.15).
_NETWORKS_CHEAPER_TO_SCAN = 2


class CloudRangeScan:
    """The lookup of a client IP in the ranges of the blocked providers."""

    ip_ranges: dict[str, set[ipaddress.IPv4Network | ipaddress.IPv6Network]]
    network_regions: dict[str, dict[str, str]]
    logger: logging.Logger

    if TYPE_CHECKING:

        def _index_of(self, provider: str) -> NetworkIndex: ...

        def _warn_empty_ranges(self, provider: str) -> None: ...

    def _holds_a_network_of(
        self,
        provider: str,
        networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network],
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
        carved: frozenset[str],
    ) -> bool:
        for network in (
            networks
            if len(networks) <= _NETWORKS_CHEAPER_TO_SCAN
            else self._index_of(provider).containing(ip_obj)
        ):
            if ip_obj in network:
                if (
                    carved
                    and (
                        region := self.network_regions.get(provider, {}).get(
                            str(network)
                        )
                    )
                    and f"{provider}:!{region}" in carved
                ):
                    continue
                return True
        return False

    def _a_ranged_provider_holds(
        self,
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
        blocked: frozenset[str],
        carved: frozenset[str],
        carving: frozenset[str],
    ) -> bool:
        # 441ad1fb's loop: a provider without ranges is warned about as it is met,
        # and the search stops at the first provider whose range holds the IP.
        for provider in blocked:
            networks = self.ip_ranges.get(provider)
            if networks:
                if self._holds_a_network_of(
                    provider,
                    networks,
                    ip_obj,
                    carved if provider in carving else _NO_CARVE_OUTS,
                ):
                    return True
            elif provider in self.ip_ranges:
                self._warn_empty_ranges(provider)
        return False
