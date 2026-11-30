from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from guard_core._emergency_exemptions import warn_unexempted_probe_paths
from guard_core._utils.log_privacy import log_ip, log_ip_text
from guard_core._utils.nat64 import nat64_table_of
from guard_core._utils.pattern_source_redaction import _redact_pattern_source_of_app
from guard_core._utils.sensitive_names import redacted_exception_text
from guard_core.handlers._dynamic_rule_events import DynamicRuleEventSenderMixin
from guard_core.handlers._dynamic_rule_intake import RunStopped
from guard_core.handlers._dynamic_rule_plan import DynamicRulePlan
from guard_core.handlers._ipban_rule_exempt import (
    DYNAMIC_RULE_BAN_REASON,
    rule_ban_target,
)
from guard_core.handlers._ipban_rule_revoke import _LIFTED, REVOKE_REWRITTEN
from guard_core.models import SecurityConfig
from guard_core.protocols.agent_protocol import (
    AgentHandlerProtocol,
    DynamicRulesProtocol,
)

if TYPE_CHECKING:
    from guard_core.handlers.ipban_handler import IPBanManager
    from guard_core.handlers.suspatterns_handler import SusPatternsManager


def _redact_pattern_list(patterns: list[str], config: SecurityConfig) -> list[str]:
    return [_redact_pattern_source_of_app(pattern, config) for pattern in patterns]


@dataclass
class RuleSideEffects:
    created_bans: list[str] = field(default_factory=list)
    created_patterns: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RuleTargets:
    """What one apply writes onto, captured once at its start: the app can be
    released during its awaits, and the next app then takes the default managers."""

    config: SecurityConfig
    ban_manager: "IPBanManager"
    patterns_manager: "SusPatternsManager"


class DynamicRuleApplicationMixin(DynamicRuleEventSenderMixin):
    config: SecurityConfig
    agent_handler: AgentHandlerProtocol | None
    _owned_bans: list[str]
    _owned_patterns: list[str]
    _refresh_attribution: Callable[[], None]
    ban_manager_of_the_app: Callable[[], "IPBanManager"]
    _run_was_stopped: Callable[[], bool]

    def _capture_rule_targets(self) -> RuleTargets:
        from guard_core.handlers.suspatterns_handler import sus_patterns_manager_for

        return RuleTargets(
            self.config,
            self.ban_manager_of_the_app(),
            sus_patterns_manager_for(self.config),
        )

    def _targets_or_live(self, targets: RuleTargets | None) -> RuleTargets:
        return targets or self._capture_rule_targets()

    def _end_run_if_stopped(self) -> None:
        if self._run_was_stopped():
            raise RunStopped

    async def _apply_side_effects(
        self,
        rules: DynamicRulesProtocol,
        effects: RuleSideEffects | None = None,
        exempt_ips: list[str] | None = None,
        targets: RuleTargets | None = None,
    ) -> None:
        targets = self._targets_or_live(targets)
        effects = effects or RuleSideEffects()
        if rules.ip_blacklist:
            await self._apply_ip_bans(
                rules.ip_blacklist,
                rules.ip_ban_duration,
                effects.created_bans,
                effects.skipped,
                targets,
            )

        self._end_run_if_stopped()
        whitelist = rules.ip_whitelist if exempt_ips is None else exempt_ips
        if whitelist:
            await self._apply_ip_whitelist(whitelist, targets)

        self._end_run_if_stopped()
        if rules.suspicious_patterns:
            await self._apply_pattern_rules(
                rules.suspicious_patterns,
                effects.created_patterns,
                effects.skipped,
                targets,
            )

    def _owned_after(
        self, listed: list[str], previously_owned: list[str], created: list[str]
    ) -> list[str]:
        kept = [entry for entry in dict.fromkeys(listed) if entry in previously_owned]
        return [*kept, *created]

    async def _undo_side_effects(
        self, effects: RuleSideEffects, targets: RuleTargets | None = None
    ) -> None:
        await self._revoke_owned(
            effects.created_bans, effects.created_patterns, targets
        )

    async def _revoke_owned(
        self,
        bans: list[str],
        patterns: list[str],
        targets: RuleTargets | None = None,
    ) -> None:
        targets = self._targets_or_live(targets)
        ip_ban_manager = targets.ban_manager
        patterns_manager = targets.patterns_manager
        revoked: list[tuple[str, int]] = []
        for ip in bans:
            try:
                outcome = await ip_ban_manager.revoke_rule_ban(ip)
            except Exception as e:
                self.logger.error(
                    f"Failed to revoke IP ban {log_ip(ip, self.config)}: "
                    f"{redacted_exception_text(e, self.config)}"
                )
                continue
            revoked.append((ip, outcome))
            if outcome in _LIFTED:
                self.logger.info(
                    f"Dynamic rule: Revoked IP ban {log_ip(ip, self.config)}"
                )
            if outcome == REVOKE_REWRITTEN:
                self.logger.info(
                    f"Dynamic rule: IP ban {log_ip(ip, self.config)} left at the "
                    "shorter ban it hid"
                )
            if outcome not in _LIFTED:
                self.logger.info(
                    f"Dynamic rule: IP ban {log_ip(ip, self.config)} left in place "
                    "(gone, or a longer ban replaced it)"
                )
        await ip_ban_manager.settle_rule_revocations(revoked)

        for pattern in patterns:
            try:
                await patterns_manager.remove_pattern(pattern)
                self.logger.info(
                    "Dynamic rule: Revoked suspicious pattern "
                    f"{_redact_pattern_source_of_app(pattern, targets.config)}"
                )
            except Exception as e:
                self.logger.error(
                    f"Failed to revoke suspicious pattern: "
                    f"{redacted_exception_text(e, self.config)}"
                )

    async def _apply_ip_bans(
        self,
        ip_list: list[str],
        duration: int,
        created: list[str] | None = None,
        skipped: list[str] | None = None,
        targets: RuleTargets | None = None,
    ) -> None:
        targets = self._targets_or_live(targets)
        created = created if created is not None else []
        skipped = skipped if skipped is not None else []
        for ip in ip_list:
            self._end_run_if_stopped()
            try:
                await self._ban_rule_ip(ip, duration, created, skipped, targets)
            except Exception as e:
                self.logger.error(
                    f"Failed to ban IP {log_ip(ip, self.config)}: "
                    f"{redacted_exception_text(e, self.config)}"
                )

    async def _ban_rule_ip(
        self,
        ip: str,
        duration: int,
        created: list[str],
        skipped: list[str],
        targets: RuleTargets,
    ) -> None:
        ip_ban_manager = targets.ban_manager

        canonical = rule_ban_target(ip, nat64_table_of(targets.config))[1]
        takes_ownership = (
            canonical not in self._owned_bans
            and not await ip_ban_manager.is_ip_banned(canonical)
        )
        if await ip_ban_manager.ban_ip(ip, duration, DYNAMIC_RULE_BAN_REASON):
            self.logger.info(
                f"Dynamic rule: Banned IP {log_ip(ip, self.config)} for {duration}s"
            )
            if takes_ownership and canonical not in created:
                created.append(canonical)
            return
        refusal = ip_ban_manager._self_dos_refusal_reason(canonical)
        if refusal is not None:
            skipped.append(f"ip_blacklist: {ip} (ban refused: {refusal})")

    async def _apply_ip_whitelist(
        self, ip_list: list[str], targets: RuleTargets | None = None
    ) -> None:
        ip_ban_manager = self._targets_or_live(targets).ban_manager

        ranges = [ip for ip in ip_list if "/" in ip]
        if ranges:
            try:
                await ip_ban_manager.unban_inside(ranges)
                await ip_ban_manager.forget_strikes_inside(ranges)
            except Exception as e:
                self.logger.error(
                    f"Failed to whitelist ranges {ranges}: "
                    f"{redacted_exception_text(e, self.config)}"
                )
        for ip in ip_list:
            try:
                if "/" not in ip:
                    await ip_ban_manager.unban_ip(ip, reason="dynamic_rule_whitelist")
                self.logger.info(
                    f"Dynamic rule: Whitelisted IP {log_ip(ip, self.config)}"
                )
            except Exception as e:
                self.logger.error(
                    f"Failed to whitelist IP {log_ip(ip, self.config)}: "
                    f"{redacted_exception_text(e, self.config)}"
                )

    async def _apply_pattern_rules(
        self,
        patterns: list[str],
        created: list[str] | None = None,
        skipped: list[str] | None = None,
        targets: RuleTargets | None = None,
    ) -> None:
        targets = self._targets_or_live(targets)
        created = created if created is not None else []
        skipped = skipped if skipped is not None else []
        patterns_manager = targets.patterns_manager
        known = set(patterns_manager.patterns)
        candidates = [p for p in dict.fromkeys(patterns) if p not in known]
        rejected: list[str] = []
        added: list[str] = []
        for pattern in candidates:
            self._end_run_if_stopped()
            if await patterns_manager.add_pattern(pattern):
                created.append(pattern)
                added.append(pattern)
            else:
                rejected.append(pattern)
        if added:
            shown = _redact_pattern_list(added, targets.config)
            self.logger.info(f"Dynamic rule: Added suspicious patterns {shown}")

        if rejected:
            skipped.extend(
                f"suspicious_patterns: pattern {pattern!r} rejected"
                for pattern in _redact_pattern_list(rejected, targets.config)
            )
            redacted = _redact_pattern_list(rejected, targets.config)
            self.logger.warning(f"Dynamic rule: rejected patterns {redacted}")

    async def _announce_emergency_mode(self, whitelist: list[str]) -> None:
        self.logger.critical(
            "[EMERGENCY MODE] ACTIVATED - Enhanced security posture enabled"
        )
        warn_unexempted_probe_paths(self.config, self.logger)
        if self.agent_handler:
            await self._send_emergency_event(whitelist)

    async def _revoke_stale_side_effects(
        self,
        rules: DynamicRulesProtocol,
        effects: RuleSideEffects,
        targets: RuleTargets | None = None,
    ) -> None:
        targets = self._targets_or_live(targets)
        nat64 = nat64_table_of(targets.config)
        listed = [rule_ban_target(ip, nat64)[1] for ip in rules.ip_blacklist]
        previous = [rule_ban_target(ip, nat64)[1] for ip in self._owned_bans]
        bans = self._owned_after(listed, previous, effects.created_bans)
        patterns = self._owned_after(
            rules.suspicious_patterns, self._owned_patterns, effects.created_patterns
        )
        stale_bans = await self._stale_rule_bans(set(listed), targets)
        stale_patterns = [p for p in self._owned_patterns if p not in patterns]
        self._owned_bans, self._owned_patterns = bans, patterns
        await self._revoke_owned(stale_bans, stale_patterns, targets)

    async def _stale_rule_bans(
        self, listed: set[str], targets: RuleTargets | None = None
    ) -> list[str]:
        """The bans a rule owns, here or in Redis (a worker that restarted or
        never applied the earlier set owns nothing locally), that the new set
        does not list."""
        targets = self._targets_or_live(targets)
        ip_ban_manager = targets.ban_manager

        nat64 = nat64_table_of(targets.config)
        owned = [rule_ban_target(ip, nat64)[1] for ip in self._owned_bans]
        try:
            owned.extend(await ip_ban_manager.owned_rule_ban_targets())
        except Exception as e:
            self.logger.error(
                f"Failed to list the bans a dynamic rule owns: "
                f"{redacted_exception_text(e, self.config)}"
            )
        return [ip for ip in dict.fromkeys(owned) if ip not in listed]

    async def _revoke_all_owned(self) -> None:
        stale_bans = await self._stale_rule_bans(set())
        patterns = self._owned_patterns
        self._owned_bans, self._owned_patterns = [], []
        self._refresh_attribution()
        await self._revoke_owned(stale_bans, patterns)

    async def _announce_plan(self, plan: DynamicRulePlan) -> None:
        for level, message in plan.messages:
            self.logger.log(level, log_ip_text(message, self.config))
        if plan.emergency_whitelist is not None:
            await self._announce_emergency_mode(plan.emergency_whitelist)
