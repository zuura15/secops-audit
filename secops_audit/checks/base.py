"""Shared check-module base and finding constructors."""

from __future__ import annotations

from typing import Any, Optional

from secops_audit.models import PROFILE_RANK, SEVERITY_RANK, STATUS_RANK, CheckSpec, Finding


class CheckModule:
    name = ""
    description = ""

    def specs(self) -> list[CheckSpec]:
        return []

    def active(self, ctx: Any) -> list[CheckSpec]:
        limit = PROFILE_RANK[ctx.profile]
        return [spec for spec in self.specs() if PROFILE_RANK[spec.min_profile] <= limit]

    def run(self, ctx: Any) -> list[Finding]:
        raise NotImplementedError


def by_id(specs: list[CheckSpec]) -> dict[str, CheckSpec]:
    return {spec.id: spec for spec in specs}


def result(
    spec: CheckSpec,
    status: str,
    severity: str,
    summary: str,
    details: Optional[dict[str, Any]] = None,
    remediation: str = "",
) -> Finding:
    return Finding(
        id=spec.id,
        module=spec.module,
        status=status,
        severity=severity,
        summary=summary,
        details=details or {},
        remediation=remediation,
    )


def skipped(spec: CheckSpec, reason: str, remediation: str = "") -> Finding:
    return result(spec, "skipped", "info", reason, {"reason": reason}, remediation)


def prefer(status: str, severity: str, new_status: str, new_severity: str) -> tuple[str, str]:
    if STATUS_RANK[new_status] > STATUS_RANK[status]:
        return new_status, new_severity
    if STATUS_RANK[new_status] == STATUS_RANK[status] and SEVERITY_RANK[new_severity] > SEVERITY_RANK[severity]:
        return new_status, new_severity
    return status, severity
