"""Run selected modules against one host and build a report."""

from __future__ import annotations

import traceback
from datetime import datetime
from typing import Any, Optional

from secops_audit.checks.registry import select_modules
from secops_audit.context import Context
from secops_audit.models import Finding
from secops_audit.netprobe import NetProbe
from secops_audit.report import build_report
from secops_audit.state import StateStore
from secops_audit.util import utcnow


def run_audit(
    host: Any,
    config: dict[str, Any],
    *,
    state: Optional[StateStore] = None,
    threat_feed: Optional[dict[str, Any]] = None,
    threat_error: Optional[str] = None,
    now: Optional[datetime] = None,
    verbose: bool = False,
    netprobe: Optional[NetProbe] = None,
    github: Any = None,
    only: Optional[str] = None,
    skip: Optional[str] = None,
) -> dict[str, Any]:
    moment = now or utcnow()
    profile = str(config.get("profile") or "standard")
    ctx = Context(
        host,
        config,
        state=state,
        profile=profile,
        threat_feed=threat_feed,
        threat_error=threat_error,
        now=moment,
        verbose=verbose,
        netprobe=netprobe,
        github=github,
    )
    findings: list[Finding] = []
    try:
        for module in select_modules(only, skip, config):
            try:
                produced = module.run(ctx)
            except Exception as exc:
                details: dict[str, Any] = {"error": f"{exc.__class__.__name__}: {exc}"}
                if verbose:
                    details["traceback"] = traceback.format_exc()
                produced = [
                    Finding(
                        id=f"{module.name}.error",
                        module=module.name,
                        status="fail",
                        severity="high",
                        summary=f"{module.name} failed while running: {exc.__class__.__name__}: {exc}",
                        details=details,
                        remediation="Re-run with --verbose and inspect the module traceback.",
                    )
                ]
            for item in produced:
                if not isinstance(item, Finding):
                    raise TypeError(f"{module.name} returned a non-finding")
                findings.append(item)
    finally:
        if state is not None:
            state.save()
    return build_report(findings, host.describe(), moment, profile)
