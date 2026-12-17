"""Module order and selection."""

from __future__ import annotations

from typing import Any, Optional

from secops_audit.checks.base import CheckModule
from secops_audit.checks.docker_audit import DockerModule
from secops_audit.checks.github_repos import GitHubReposModule
from secops_audit.checks.hygiene import HygieneModule
from secops_audit.checks.intrusion import IntrusionModule
from secops_audit.checks.network import NetworkModule
from secops_audit.checks.origin import OriginModule
from secops_audit.checks.persistence import PersistenceModule
from secops_audit.checks.ssh_auth import SshAuthModule
from secops_audit.checks.threat import ThreatModule
from secops_audit.checks.web_logs import WebLogsModule
from secops_audit.config import dig
from secops_audit.errors import UsageError
from secops_audit.models import CheckSpec
from secops_audit.util import parse_csv


def all_modules() -> list[CheckModule]:
    return [
        SshAuthModule(),
        PersistenceModule(),
        IntrusionModule(),
        NetworkModule(),
        DockerModule(),
        WebLogsModule(),
        OriginModule(),
        HygieneModule(),
        GitHubReposModule(),
        ThreatModule(),
    ]


def iter_specs() -> list[CheckSpec]:
    specs: list[CheckSpec] = []
    for module in all_modules():
        specs.extend(module.specs())
    return specs


def select_modules(only: Optional[str], skip: Optional[str], config: dict[str, Any]) -> list[CheckModule]:
    modules = all_modules()
    known = [module.name for module in modules]
    only_list = parse_csv(only)
    skip_list = parse_csv(skip)
    unknown = sorted((set(only_list) | set(skip_list)) - set(known))
    if unknown:
        raise UsageError(f"unknown module(s): {', '.join(unknown)}. Known: {', '.join(known)}")
    only_set = set(only_list) if only_list else None
    skip_set = set(skip_list)
    selected: list[CheckModule] = []
    for module in modules:
        enabled = dig(config, f"modules.{module.name}.enabled", True)
        if only_set is not None:
            if module.name not in only_set:
                continue
        elif enabled is False:
            continue
        if module.name in skip_set:
            continue
        selected.append(module)
    if not selected:
        raise UsageError("no modules selected")
    return selected
