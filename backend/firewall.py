"""Controlled firewall enforcement adapter architecture for ThreatLens (Phase 5 Step 1).

Security invariants:
- No real OS firewall commands or shell execution (`pf`, `iptables`, `nft`, `subprocess`).
- Real enforcement remains disabled by default; only `dry_run` and `mock` adapters are permitted.
- Protected IPs (loopback, unspecified, link-local, multicast, current user/management/gateway IPs)
  are rejected before reaching any adapter enforcement rule.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import os
import socket
from threading import RLock
from typing import Any, Iterable, Literal


class FirewallError(RuntimeError):
    """Base error raised for controlled firewall enforcement or configuration failures."""


class ProtectedIPError(FirewallError):
    """Raised when enforcement targets a protected, local, gateway, or management IP."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def normalize_firewall_ip(raw_ip: str) -> str:
    """Validate and canonicalize an IPv4 or IPv6 address for firewall rule operations."""
    cleaned = raw_ip.strip()
    if not cleaned:
        raise FirewallError("IP address must not be empty.")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise FirewallError(f"Invalid IP address for firewall enforcement: {raw_ip!r}") from exc


def _discover_local_host_ips() -> set[str]:
    """Best-effort, shell-free lookup of host interface IPs from stdlib socket resolution."""
    discovered: set[str] = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            raw_addr = info[4][0]
            if not raw_addr:
                continue
            addr_no_zone = str(raw_addr).split("%", 1)[0]
            try:
                discovered.add(str(ipaddress.ip_address(addr_no_zone)))
            except ValueError:
                continue
    except OSError:
        pass
    return discovered


def collect_protected_ips(extra_ips: Iterable[str | None] | None = None) -> set[str]:
    """Build normalized protected IP set from env config, local host interfaces, and caller context."""
    protected: set[str] = _discover_local_host_ips()
    env_candidates: list[str] = []
    raw_list = os.getenv("THREATLENS_PROTECTED_IPS", "")
    if raw_list.strip():
        env_candidates.extend(part.strip() for part in raw_list.split(",") if part.strip())
    raw_gw = os.getenv("THREATLENS_GATEWAY_IP", "").strip()
    if raw_gw:
        env_candidates.append(raw_gw)
    if extra_ips is not None:
        env_candidates.extend(str(ip).strip() for ip in extra_ips if ip is not None and str(ip).strip())

    for candidate in env_candidates:
        try:
            protected.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    return protected


def is_protected_ip(
    ip_str: str,
    *,
    protected_ips: Iterable[str | None] | None = None,
) -> tuple[bool, str | None]:
    """Return (is_protected, reason) if IP must never be automatically blocked by the firewall."""
    canonical = normalize_firewall_ip(ip_str)
    parsed = ipaddress.ip_address(canonical)
    if parsed.is_loopback:
        return True, f"Refusing firewall enforcement on loopback address {canonical}."
    if parsed.is_unspecified:
        return True, f"Refusing firewall enforcement on unspecified address {canonical}."
    if parsed.is_link_local:
        return True, f"Refusing firewall enforcement on link-local/management address {canonical}."
    if parsed.is_multicast:
        return True, f"Refusing firewall enforcement on multicast address {canonical}."

    protected_set = collect_protected_ips(protected_ips)
    if canonical in protected_set:
        return True, (
            f"Refusing firewall enforcement on protected user, gateway, or management IP {canonical}."
        )
    return False, None


def check_enforceable_ip(
    ip_str: str,
    *,
    protected_ips: Iterable[str | None] | None = None,
) -> str:
    """Validate IP format and ensure it is safe to enforce on the firewall adapter."""
    canonical = normalize_firewall_ip(ip_str)
    blocked, reason = is_protected_ip(canonical, protected_ips=protected_ips)
    if blocked:
        raise ProtectedIPError(reason or f"IP {canonical} is protected from firewall blocking.")
    return canonical


@dataclass(frozen=True)
class FirewallOperationResult:
    """Outcome of a single firewall add_block or remove_block call."""

    success: bool
    adapter_name: str
    action: Literal["add_block", "remove_block"]
    ip: str
    blocked: bool
    duration_minutes: int | None
    expires_at: str | None
    reason: str | None
    timestamp: str
    dry_run: bool
    real_enforcement: bool
    already_applied: bool = False
    error: str | None = None
    detail: str | None = None

    @property
    def firewall_status(self) -> str:
        """Normalized persistence status distinguishing simulated/dry-run from real enforcement."""
        if not self.success:
            return "FAILED"
        if self.action == "remove_block":
            return "DRY_RUN" if self.dry_run else "REMOVED"
        if self.real_enforcement:
            return "ENFORCED"
        return "DRY_RUN" if self.dry_run else "MOCK_ENFORCED"


@dataclass(frozen=True)
class FirewallStatusResult:
    """Current firewall enforcement status for one IP address."""

    adapter_name: str
    ip: str
    enforced: bool
    blocked_at: str | None = None
    expires_at: str | None = None
    reason: str | None = None
    reference_id: str | None = None
    dry_run: bool = True
    real_enforcement: bool = False


@dataclass(frozen=True)
class FirewallHealthResult:
    """Adapter readiness and active simulated enforcement telemetry."""

    healthy: bool
    adapter_name: str
    mode: str
    real_enforcement_enabled: bool
    active_enforced_count: int
    message: str
    checked_at: str


class FirewallAdapter(ABC):
    """Abstract controlled firewall enforcement interface."""

    @property
    @abstractmethod
    def adapter_name(self) -> str:
        """Stable identifier for audit and telemetry persistence."""

    @property
    def is_real_enforcement(self) -> bool:
        """Whether this adapter modifies live host/network firewall state."""
        return False

    @property
    def is_dry_run(self) -> bool:
        """Whether operations are non-destructive dry-run logs."""
        return False

    @abstractmethod
    def add_block(
        self,
        ip: str,
        duration: int | None,
        reason: str,
        *,
        reference_id: str | None = None,
        protected_ips: Iterable[str | None] | None = None,
        now: datetime | None = None,
    ) -> FirewallOperationResult:
        """Apply or refresh a block rule for `ip` with `duration` minutes (`None` = permanent)."""

    @abstractmethod
    def remove_block(
        self,
        ip: str,
        *,
        reference_id: str | None = None,
        now: datetime | None = None,
    ) -> FirewallOperationResult:
        """Remove an existing block rule for `ip` idempotently."""

    @abstractmethod
    def get_status(
        self,
        ip: str,
        *,
        now: datetime | None = None,
    ) -> FirewallStatusResult:
        """Return whether `ip` is currently blocked by this adapter."""

    @abstractmethod
    def health_check(
        self,
        *,
        now: datetime | None = None,
    ) -> FirewallHealthResult:
        """Check adapter availability and return active state summary."""


class _BaseSimulatedFirewallAdapter(FirewallAdapter):
    """Shared in-memory rule tracking, expiry handling, and protected-IP safety checks."""

    def __init__(self, *, protected_ips: Iterable[str | None] | None = None) -> None:
        self._lock = RLock()
        self._protected_ips: set[str] = collect_protected_ips(protected_ips)
        self._rules: dict[str, dict[str, Any]] = {}
        self.calls: list[dict[str, Any]] = []

    def _purge_expired_locked(self, current: datetime) -> None:
        expired_ips = [
            ip
            for ip, rule in self._rules.items()
            if rule["expires_at"] is not None and _parse_iso(rule["expires_at"]) <= current
        ]
        for ip in expired_ips:
            self._rules.pop(ip, None)

    def _validate_duration(self, duration: int | None) -> int | None:
        if duration is None:
            return None
        resolved = int(duration)
        if resolved <= 0:
            raise FirewallError("Firewall block duration must be a positive integer or None.")
        return resolved

    def _before_add_block(
        self,
        ip: str,
        duration: int | None,
        reason: str,
        *,
        now: datetime,
    ) -> FirewallOperationResult | None:
        return None

    def _before_remove_block(
        self,
        ip: str,
        *,
        now: datetime,
    ) -> FirewallOperationResult | None:
        return None

    def _before_health_check(self, *, now: datetime) -> FirewallHealthResult | None:
        return None

    def add_block(
        self,
        ip: str,
        duration: int | None,
        reason: str,
        *,
        reference_id: str | None = None,
        protected_ips: Iterable[str | None] | None = None,
        now: datetime | None = None,
    ) -> FirewallOperationResult:
        current = now or _utc_now()
        ts = _to_iso(current)
        combined_protected = set(self._protected_ips)
        if protected_ips is not None:
            combined_protected.update(collect_protected_ips(protected_ips))
        canonical = check_enforceable_ip(ip, protected_ips=combined_protected)
        resolved_duration = self._validate_duration(duration)
        cleaned_reason = (reason or "Approved ThreatLens block").strip()
        expires_at = (
            _to_iso(current + timedelta(minutes=resolved_duration))
            if resolved_duration is not None
            else None
        )

        with self._lock:
            self._purge_expired_locked(current)
            self.calls.append(
                {
                    "action": "add_block",
                    "ip": canonical,
                    "duration": resolved_duration,
                    "reason": cleaned_reason,
                    "reference_id": reference_id,
                    "timestamp": ts,
                }
            )
            failure = self._before_add_block(
                canonical, resolved_duration, cleaned_reason, now=current
            )
            if failure is not None:
                return failure

            existing = self._rules.get(canonical)
            already_applied = (
                existing is not None
                and existing["duration_minutes"] == resolved_duration
                and existing["reason"] == cleaned_reason
                and existing["reference_id"] == reference_id
            )
            if not already_applied:
                self._rules[canonical] = {
                    "ip": canonical,
                    "blocked_at": ts,
                    "duration_minutes": resolved_duration,
                    "expires_at": expires_at,
                    "reason": cleaned_reason,
                    "reference_id": reference_id,
                }
            rule = self._rules[canonical]
            duration_label = f"{resolved_duration}m" if resolved_duration is not None else "permanent"
            detail = (
                f"[{self.adapter_name}] Block rule already active for {canonical} ({duration_label})."
                if already_applied
                else f"[{self.adapter_name}] Registered {'dry-run ' if self.is_dry_run else ''}block for {canonical} ({duration_label})."
            )
            return FirewallOperationResult(
                success=True,
                adapter_name=self.adapter_name,
                action="add_block",
                ip=canonical,
                blocked=True,
                duration_minutes=resolved_duration,
                expires_at=rule["expires_at"],
                reason=cleaned_reason,
                timestamp=ts,
                dry_run=self.is_dry_run,
                real_enforcement=self.is_real_enforcement,
                already_applied=already_applied,
                detail=detail,
            )

    def remove_block(
        self,
        ip: str,
        *,
        reference_id: str | None = None,
        now: datetime | None = None,
    ) -> FirewallOperationResult:
        current = now or _utc_now()
        ts = _to_iso(current)
        canonical = normalize_firewall_ip(ip)

        with self._lock:
            self._purge_expired_locked(current)
            self.calls.append(
                {
                    "action": "remove_block",
                    "ip": canonical,
                    "reference_id": reference_id,
                    "timestamp": ts,
                }
            )
            failure = self._before_remove_block(canonical, now=current)
            if failure is not None:
                return failure

            existed = self._rules.pop(canonical, None) is not None
            return FirewallOperationResult(
                success=True,
                adapter_name=self.adapter_name,
                action="remove_block",
                ip=canonical,
                blocked=False,
                duration_minutes=None,
                expires_at=None,
                reason=None,
                timestamp=ts,
                dry_run=self.is_dry_run,
                real_enforcement=self.is_real_enforcement,
                already_applied=not existed,
                detail=(
                    f"[{self.adapter_name}] Removed block rule for {canonical}."
                    if existed
                    else f"[{self.adapter_name}] No active rule for {canonical} (idempotent remove)."
                ),
            )

    def get_status(
        self,
        ip: str,
        *,
        now: datetime | None = None,
    ) -> FirewallStatusResult:
        current = now or _utc_now()
        canonical = normalize_firewall_ip(ip)
        with self._lock:
            self._purge_expired_locked(current)
            rule = self._rules.get(canonical)
            if rule is None:
                return FirewallStatusResult(
                    adapter_name=self.adapter_name,
                    ip=canonical,
                    enforced=False,
                    dry_run=self.is_dry_run,
                    real_enforcement=self.is_real_enforcement,
                )
            return FirewallStatusResult(
                adapter_name=self.adapter_name,
                ip=canonical,
                enforced=True,
                blocked_at=rule["blocked_at"],
                expires_at=rule["expires_at"],
                reason=rule["reason"],
                reference_id=rule["reference_id"],
                dry_run=self.is_dry_run,
                real_enforcement=self.is_real_enforcement,
            )

    def expire_stale(self, *, now: datetime | None = None) -> list[str]:
        """Purge expired rules and return the list of IPs whose rules expired."""
        current = now or _utc_now()
        with self._lock:
            expired_ips = [
                ip
                for ip, rule in self._rules.items()
                if rule["expires_at"] is not None and _parse_iso(rule["expires_at"]) <= current
            ]
            for ip in expired_ips:
                self._rules.pop(ip, None)
            return expired_ips

    @property
    def active_blocks(self) -> dict[str, dict[str, Any]]:
        """Return a shallow snapshot of non-expired rules currently tracked by this adapter."""
        current = _utc_now()
        with self._lock:
            self._purge_expired_locked(current)
            return {ip: dict(rule) for ip, rule in self._rules.items()}


class DryRunFirewallAdapter(_BaseSimulatedFirewallAdapter):
    """Development firewall adapter that logs intended rules without modifying OS firewall state."""

    @property
    def adapter_name(self) -> str:
        return "dry_run"

    @property
    def is_dry_run(self) -> bool:
        return True

    def health_check(self, *, now: datetime | None = None) -> FirewallHealthResult:
        current = now or _utc_now()
        with self._lock:
            self._purge_expired_locked(current)
            count = len(self._rules)
        return FirewallHealthResult(
            healthy=True,
            adapter_name=self.adapter_name,
            mode="dry_run",
            real_enforcement_enabled=False,
            active_enforced_count=count,
            message=(
                "Dry-run firewall adapter active. Approved blocks log intended rules "
                "without executing shell commands or altering macOS pf."
            ),
            checked_at=_to_iso(current),
        )


class MockFirewallAdapter(_BaseSimulatedFirewallAdapter):
    """Deterministic in-memory firewall adapter for automated testing and failure injection."""

    def __init__(
        self,
        *,
        protected_ips: Iterable[str | None] | None = None,
        fail_on_add: bool = False,
        fail_on_remove: bool = False,
        fail_on_health: bool = False,
        fail_ips: Iterable[str] | None = None,
        failure_message: str = "Mock firewall adapter simulated failure.",
        raise_exception: bool = False,
    ) -> None:
        super().__init__(protected_ips=protected_ips)
        self.fail_on_add = fail_on_add
        self.fail_on_remove = fail_on_remove
        self.fail_on_health = fail_on_health
        self.fail_ips: set[str] = {normalize_firewall_ip(ip) for ip in (fail_ips or ())}
        self.failure_message = failure_message
        self.raise_exception = raise_exception

    @property
    def adapter_name(self) -> str:
        return "mock"

    def reset(self) -> None:
        """Clear tracked rules, call history, and failure switches."""
        with self._lock:
            self._rules.clear()
            self.calls.clear()
            self.fail_on_add = False
            self.fail_on_remove = False
            self.fail_on_health = False
            self.fail_ips.clear()
            self.raise_exception = False

    def _before_add_block(
        self,
        ip: str,
        duration: int | None,
        reason: str,
        *,
        now: datetime,
    ) -> FirewallOperationResult | None:
        if not (self.fail_on_add or ip in self.fail_ips):
            return None
        if self.raise_exception:
            raise FirewallError(self.failure_message)
        return FirewallOperationResult(
            success=False,
            adapter_name=self.adapter_name,
            action="add_block",
            ip=ip,
            blocked=ip in self._rules,
            duration_minutes=duration,
            expires_at=None,
            reason=reason,
            timestamp=_to_iso(now),
            dry_run=False,
            real_enforcement=False,
            error=self.failure_message,
            detail=self.failure_message,
        )

    def _before_remove_block(
        self,
        ip: str,
        *,
        now: datetime,
    ) -> FirewallOperationResult | None:
        if not (self.fail_on_remove or ip in self.fail_ips):
            return None
        if self.raise_exception:
            raise FirewallError(self.failure_message)
        return FirewallOperationResult(
            success=False,
            adapter_name=self.adapter_name,
            action="remove_block",
            ip=ip,
            blocked=ip in self._rules,
            duration_minutes=None,
            expires_at=None,
            reason=None,
            timestamp=_to_iso(now),
            dry_run=False,
            real_enforcement=False,
            error=self.failure_message,
            detail=self.failure_message,
        )

    def health_check(self, *, now: datetime | None = None) -> FirewallHealthResult:
        current = now or _utc_now()
        with self._lock:
            self._purge_expired_locked(current)
            count = len(self._rules)
        if self.fail_on_health:
            return FirewallHealthResult(
                healthy=False,
                adapter_name=self.adapter_name,
                mode="mock",
                real_enforcement_enabled=False,
                active_enforced_count=count,
                message=self.failure_message,
                checked_at=_to_iso(current),
            )
        return FirewallHealthResult(
            healthy=True,
            adapter_name=self.adapter_name,
            mode="mock",
            real_enforcement_enabled=False,
            active_enforced_count=count,
            message="Mock firewall adapter ready (in-memory test enforcement only).",
            checked_at=_to_iso(current),
        )


def is_real_firewall_enabled() -> bool:
    """Real OS firewall enforcement is strictly disabled in Phase 5 Step 1."""
    return False


def get_configured_firewall_mode() -> str:
    """Return configured firewall adapter mode (`dry_run` by default)."""
    return os.getenv("THREATLENS_FIREWALL_ADAPTER", "dry_run").strip().lower() or "dry_run"


def create_firewall_adapter(
    mode: str | None = None,
    *,
    protected_ips: Iterable[str | None] | None = None,
) -> FirewallAdapter:
    """Instantiate a controlled non-OS firewall adapter (`dry_run` or `mock`)."""
    raw_enabled = os.getenv("THREATLENS_FIREWALL_ENABLED", "false").strip().lower()
    if raw_enabled in {"1", "true", "yes", "on"}:
        raise FirewallError(
            "Real OS firewall enforcement is disabled in Phase 5 Step 1; "
            "THREATLENS_FIREWALL_ENABLED must remain false."
        )

    selected = (mode or get_configured_firewall_mode()).strip().lower()
    if selected == "dry_run":
        return DryRunFirewallAdapter(protected_ips=protected_ips)
    if selected == "mock":
        return MockFirewallAdapter(protected_ips=protected_ips)
    raise FirewallError(
        f"Unsupported firewall adapter {selected!r}. Only 'dry_run' and 'mock' are permitted "
        "(no OS firewall commands or macOS pf modifications in Step 1)."
    )


_DEFAULT_ADAPTER_LOCK = RLock()
_ACTIVE_ADAPTER: FirewallAdapter | None = None


def get_firewall_adapter() -> FirewallAdapter:
    """Return the process-wide controlled firewall adapter (defaults to DryRunFirewallAdapter)."""
    global _ACTIVE_ADAPTER
    with _DEFAULT_ADAPTER_LOCK:
        if _ACTIVE_ADAPTER is None:
            _ACTIVE_ADAPTER = create_firewall_adapter()
        return _ACTIVE_ADAPTER


def set_firewall_adapter(adapter: FirewallAdapter | None) -> FirewallAdapter:
    """Set or reset the active firewall adapter (for startup wiring and isolated tests)."""
    global _ACTIVE_ADAPTER
    with _DEFAULT_ADAPTER_LOCK:
        _ACTIVE_ADAPTER = adapter if adapter is not None else create_firewall_adapter()
        return _ACTIVE_ADAPTER
