"""Finding, check metadata, and exit-code rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

STATUSES = ("pass", "info", "warn", "fail", "skipped")
SEVERITIES = ("info", "low", "medium", "high", "critical")
PROFILES = ("quick", "standard", "deep")

STATUS_RANK = {"skipped": 0, "pass": 1, "info": 2, "warn": 3, "fail": 4}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
PROFILE_RANK = {"quick": 1, "standard": 2, "deep": 3}


@dataclass(frozen=True)
class CheckSpec:
    """Static description of one check, used by ``--list-checks`` and profiles."""

    id: str
    module: str
    description: str
    root_recommended: bool = False
    min_profile: str = "standard"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "module": self.module,
            "description": self.description,
            "root_recommended": self.root_recommended,
            "min_profile": self.min_profile,
        }


@dataclass
class Finding:
    """One check result. ``details`` must stay JSON-serializable."""

    id: str
    module: str
    status: str
    severity: str
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"invalid status {self.status!r} for {self.id}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity {self.severity!r} for {self.id}")
        if not isinstance(self.details, dict):
            raise ValueError(f"details for {self.id} must be a dict")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "module": self.module,
            "status": self.status,
            "severity": self.severity,
            "summary": self.summary,
            "details": self.details,
            "remediation": self.remediation,
        }


def finding_weight(item: Finding) -> int:
    """Map one finding to an exit-code contribution: 0, 1, or 2.

    ``pass``, ``info``, and ``skipped`` do not change the exit code.
    ``warn`` or medium severity contributes 1.
    ``fail`` or high/critical severity contributes 2.
    """
    if item.status in ("skipped", "pass", "info"):
        return 0
    if item.status == "fail" or item.severity in ("high", "critical"):
        return 2
    if item.status == "warn" or item.severity == "medium":
        return 1
    return 0


def exit_code(findings: list[Finding], runtime_error: bool = False) -> int:
    """Process exit code for a completed (or failed-to-start) audit.

    0 all pass/info/skipped, 1 warn/medium, 2 fail/high/critical, 3 runtime.
    A runtime error outranks findings because the audit is incomplete.
    """
    if runtime_error:
        return 3
    weight = 0
    for item in findings:
        weight = max(weight, finding_weight(item))
    return weight


def overall_label(code: int) -> str:
    return {0: "pass", 1: "warn", 2: "fail", 3: "error"}.get(code, "error")


def worst_status(statuses: list[str]) -> str:
    if not statuses:
        return "skipped"
    return max(statuses, key=lambda status: STATUS_RANK[status])


def worst_severity(severities: list[str]) -> str:
    if not severities:
        return "info"
    return max(severities, key=lambda severity: SEVERITY_RANK[severity])


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda item: (
            -STATUS_RANK[item.status],
            -SEVERITY_RANK[item.severity],
            item.module,
            item.id,
        ),
    )
