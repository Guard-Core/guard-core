import asyncio
import ipaddress
import logging
from collections.abc import Callable, Iterable, MutableMapping
from typing import TYPE_CHECKING

from guard_core._utils.app_scope import (
    SHARED_BY_APPS,
    _current_app_scope,
    app_scope_of,
    in_app_scope,
)
from guard_core._utils.log_privacy import log_ip
from guard_core._utils.nat64 import nat64_table_of
from guard_core._utils.sensitive_names import redacted_exception_text
from guard_core.handlers._dynamic_rule_persistence import BAN_FLOORS_NAMESPACE
from guard_core.handlers._ipban_cache import _Network
from guard_core.handlers._ipban_coverage import NetworkCoverage
from guard_core.handlers._ipban_events import IpBanEventMixin
from guard_core.handlers._ipban_lookup import IpBanLookupMixin
from guard_core.handlers._ipban_recidive import IpBanRecidiveMixin
from guard_core.handlers._ipban_rule_exempt import IpBanRuleExemptionMixin
from guard_core.handlers._redis_scan_unlink import scan_unlink
from guard_core.protocols.agent_protocol import AgentHandlerProtocol
from guard_core.protocols.redis_protocol import RedisHandlerProtocol
from guard_core.utils import _canonicalize_ip

if TYPE_CHECKING:
    from guard_core.models import SecurityConfig

_BATCH = 2000
_MEMORY_BATCH = 1000
_EVENT_BATCH = 100
_STRIKE_PATTERNS = (
    "rate_limit:violations:*",
    "detection:strikes*",
    "recidive:*",
)


def _network_member_covered(member: str, coverage: NetworkCoverage) -> bool:
    try:
        return coverage.covers_network(ipaddress.ip_network(member, strict=False))
    except ValueError:
        return False


def _network_of_cidr_text(text: str) -> _Network | None:
    if "/" not in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _member_covered(namespace: str, member: str, coverage: NetworkCoverage) -> bool:
    if namespace == "banned_ips":
        return coverage.covers_address(member)
    return _network_member_covered(member, coverage)


def _floors_of(deletes: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(f"{BAN_FLOORS_NAMESPACE}:{namespace}", key) for namespace, key in deletes]


def _strike_key_inside(coverage: NetworkCoverage, stem: str) -> Callable[[str], bool]:
    def inside(key: str) -> bool:
        return _network_member_covered(key[len(stem) :].split("|", 1)[0], coverage)

    return inside


class IpBanQueryMixin(
    IpBanLookupMixin, IpBanEventMixin, IpBanRuleExemptionMixin, IpBanRecidiveMixin
):
    banned_ips: MutableMapping[str, float]
    banned_networks: list[tuple[_Network, float]]
    _foreign_network_expiries: dict[str, float]
    redis_handler: RedisHandlerProtocol | None = None
    logger: logging.Logger

    async def _unban_cidr(self, network: _Network, reason: str) -> None:
        self.banned_networks = [
            (banned, expiry)
            for banned, expiry in self.banned_networks
            if banned != network
        ]
        self._purge_banned_ip(str(network))
        self._foreign_network_expiries.pop(str(network), None)
        if self.redis_handler:
            bans = [
                ("banned_networks", str(network)),
                ("banned_identities", str(network)),
            ]
            await self._write_with_version_bump(
                self.redis_handler, deletes=[*bans, *_floors_of(bans)]
            )
        await self._forget_strikes(str(network))
        if self.agent_handler:
            await self._send_unban_event(self.agent_handler, str(network), reason)

    async def unban_inside(self, entries: Iterable[str]) -> None:
        networks = [ipaddress.ip_network(entry, strict=False) for entry in entries]
        if not networks:
            return
        coverage = NetworkCoverage(networks)
        removed = await self._unban_memory_inside(coverage)
        if self.redis_handler:
            removed.extend(await self._unban_redis_inside(self.redis_handler, coverage))
        members = list(dict.fromkeys(removed))
        await self._forget_strikes_of(members)
        if self.agent_handler:
            await self._send_unban_events(
                self.agent_handler, members, "dynamic_rule_whitelist"
            )

    async def _forget_strikes_of(self, members: list[str]) -> None:
        for start in range(0, len(members), _EVENT_BATCH):
            for member in members[start : start + _EVENT_BATCH]:
                await self._forget_strikes(member)
            await asyncio.sleep(0)

    async def _forget_strikes(self, ip: str, strict: bool = False) -> None:
        from guard_core.core.checks._strike_forget import forget_identity_strikes
        from guard_core.handlers.ratelimit_handler import (
            forget_by_ip_strikes,
            forget_shared_violations,
        )

        forget_identity_strikes(ip)
        forget_by_ip_strikes(ip)
        self._forget_recidive_in_memory(ip)
        if not self.redis_handler:
            return
        try:
            await forget_shared_violations(self.redis_handler, ip)
            await self.redis_handler.forget_detection_strikes(ip)
            await self.redis_handler.delete("recidive", ip)
        except Exception as e:
            if strict:
                raise
            self.logger.warning(
                "Redis strikes of %s could not be cleared: %s",
                log_ip(ip, self.config),
                redacted_exception_text(e, self.config),
            )

    async def forget_strikes_of_ip(self, ip: str, strict: bool = False) -> None:
        await self._forget_strikes(
            _canonicalize_ip(ip, nat64_table_of(self.config), self.config), strict
        )

    async def forget_strikes_inside(
        self, entries: Iterable[str], strict: bool = False
    ) -> None:
        networks = [ipaddress.ip_network(entry, strict=False) for entry in entries]
        if not networks:
            return
        coverage = NetworkCoverage(networks)
        from guard_core.core.checks._strike_forget import forget_identities_inside
        from guard_core.handlers.ratelimit_handler import forget_by_ip_strikes_inside

        forget_identities_inside(coverage.covers_member)
        forget_by_ip_strikes_inside(coverage.covers_member)
        self._forget_recidive_inside(coverage)
        if not self.redis_handler:
            return
        try:
            await self._unlink_strikes_inside(self.redis_handler, coverage)
        except Exception as e:
            if strict:
                raise
            self.logger.warning(
                "Redis strikes inside a range could not be cleared: %s",
                redacted_exception_text(e, self.config),
            )

    def _forget_recidive_inside(self, coverage: NetworkCoverage) -> None:
        for identity in list(self.recidive_history):
            if _network_member_covered(identity, coverage):
                del self.recidive_history[identity]

    async def _unlink_strikes_inside(
        self, redis_handler: RedisHandlerProtocol, coverage: NetworkCoverage
    ) -> None:
        prefix = redis_handler.config.redis_prefix
        async with redis_handler.get_connection() as conn:
            for stem in (
                f"{prefix}rate_limit:violations:",
                f"{prefix}detection:strikes:",
                f"{prefix}detection:strikes_index:",
                f"{prefix}recidive:",
            ):
                await scan_unlink(conn, f"{stem}*", _strike_key_inside(coverage, stem))

    async def _forget_all_strikes(self) -> None:
        from guard_core.core.checks._strike_forget import forget_all_strikes
        from guard_core.handlers.ratelimit_handler import clear_by_ip_strikes

        forget_all_strikes()
        clear_by_ip_strikes()
        self.recidive_history.clear()
        if not self.redis_handler:
            return
        try:
            await self._unlink_prefixed(self.redis_handler, _STRIKE_PATTERNS)
        except Exception as e:
            self.logger.warning(
                "Redis strikes could not be cleared: %s",
                redacted_exception_text(e, self.config),
            )

    async def _unlink_prefixed(
        self, redis_handler: RedisHandlerProtocol, patterns: Iterable[str]
    ) -> None:
        prefix = redis_handler.config.redis_prefix
        async with redis_handler.get_connection() as conn:
            for pattern in patterns:
                await scan_unlink(conn, f"{prefix}{pattern}")

    async def _send_unban_events(
        self, agent_handler: AgentHandlerProtocol, members: list[str], reason: str
    ) -> None:
        for start in range(0, len(members), _EVENT_BATCH):
            for member in members[start : start + _EVENT_BATCH]:
                await self._send_unban_event(agent_handler, member, reason)
            await asyncio.sleep(0)

    async def _unban_memory_inside(self, coverage: NetworkCoverage) -> list[str]:
        removed: list[str] = []
        kept: list[tuple[_Network, float]] = []
        for banned, expiry in self.banned_networks:
            if coverage.covers_network(banned):
                removed.append(str(banned))
                self._foreign_network_expiries.pop(str(banned), None)
            else:
                kept.append((banned, expiry))
        self.banned_networks = kept
        keys = list(self.banned_ips)
        for start in range(0, len(keys), _MEMORY_BATCH):
            for ip in keys[start : start + _MEMORY_BATCH]:
                if _member_covered(
                    "banned_identities" if "/" in ip else "banned_ips", ip, coverage
                ):
                    self._purge_banned_ip(ip)
                    removed.append(ip)
            await asyncio.sleep(0)
        return removed

    async def _unban_redis_inside(
        self, redis_handler: RedisHandlerProtocol, coverage: NetworkCoverage
    ) -> list[str]:
        removed: list[str] = []
        prefix = redis_handler.config.redis_prefix
        try:
            async with redis_handler.get_connection() as conn:
                for namespace in ("banned_ips", "banned_networks", "banned_identities"):
                    stem = f"{prefix}{namespace}:"
                    batch: list[str] = []
                    async for key in conn.scan_iter(match=f"{stem}*", count=_BATCH):
                        member = key[len(stem) :]
                        if _member_covered(namespace, member, coverage):
                            batch.extend(
                                (
                                    key,
                                    f"{prefix}{BAN_FLOORS_NAMESPACE}:{namespace}:{member}",
                                )
                            )
                            removed.append(member)
                        if len(batch) >= _BATCH:
                            await self._unlink_with_version_bump(
                                redis_handler, conn, batch
                            )
                            batch.clear()
                            await asyncio.sleep(0)
                    if batch:
                        await self._unlink_with_version_bump(redis_handler, conn, batch)
        except Exception as e:
            self.logger.warning(
                "Redis unban of whitelisted ranges failed: %s",
                redacted_exception_text(e, self.config),
            )
        return removed

    async def unban_ip(
        self,
        ip: str,
        *,
        reason: str = "manual_unban",
        config: "SecurityConfig | None" = None,
    ) -> None:
        if config is not None:
            with in_app_scope(app_scope_of(config)):
                await self.unban_ip(ip, reason=reason)
            return
        if _current_app_scope.get() is None and self.__dict__.get(SHARED_BY_APPS):
            await self._unban_ip_across_sharing_apps(ip, reason)
            return
        network = _network_of_cidr_text(ip)
        if network is not None:
            await self._unban_cidr(network, reason)
            return
        ip = _canonicalize_ip(ip, nat64_table_of(self.config), self.config)
        identity = self._grouped_identity_of(ip, self.config)
        self._purge_banned_ip(ip)
        deletes = [("banned_ips", ip)]
        if identity is not None:
            self._purge_banned_ip(identity)
            deletes.append(("banned_identities", identity))
        deletes.extend(_floors_of(deletes))

        if self.redis_handler:
            await self._write_with_version_bump(self.redis_handler, deletes=deletes)

        await self._forget_strikes(ip)
        if identity is not None:
            await self._forget_strikes(identity)

        if self.agent_handler:
            await self._send_unban_event(self.agent_handler, ip, reason)

    async def _unban_ip_across_sharing_apps(self, ip: str, reason: str) -> None: ...

    async def reset(self) -> None:
        self.banned_ips.clear()
        self.banned_networks.clear()
        self._foreign_network_expiries.clear()
        if self.redis_handler:
            await self._unlink_prefixed(
                self.redis_handler,
                (
                    "banned_ips:*",
                    "banned_networks:*",
                    "banned_identities:*",
                    f"{BAN_FLOORS_NAMESPACE}:*",
                ),
            )
        await self._bump_ban_version()
        self._forget_shared_state()
        await self._forget_all_strikes()
