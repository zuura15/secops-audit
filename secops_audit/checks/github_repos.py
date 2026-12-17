"""GitHub repository visibility drift and redacted secret checks."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Optional

from secops_audit.checks.base import CheckModule, by_id, result, skipped
from secops_audit.config import dig
from secops_audit.githubapi import (
    GitHubError,
    builtin_patterns,
    compile_extra,
    filename_hit,
    resolve_client,
    safe_login,
    scan_text,
)
from secops_audit.models import SEVERITY_RANK, CheckSpec
from secops_audit.state import section_items
from secops_audit.util import isoformat

MODULE = "github_repos"

SPECS = [
    CheckSpec(
        "github.visibility",
        MODULE,
        "Repository visibility drift, including a private repository that becomes public.",
        min_profile="standard",
    ),
    CheckSpec(
        "github.secrets",
        MODULE,
        "Recent commit diffs and added filenames checked for secrets, with matches redacted.",
        min_profile="standard",
    ),
]

_ADDED = {"added", "renamed"}


class GitHubReposModule(CheckModule):
    name = MODULE
    description = "GitHub visibility drift and redacted secret leaks across public and private repositories."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        if not active:
            return []
        owners, include_authenticated = _targets(ctx)
        if not owners and not include_authenticated:
            reason = "GitHub repository scanning is not configured."
            remediation = "Set github_repos.owners or github_repos.scan_authenticated_user. Do not put a token in the config."
            return [skipped(spec, reason, remediation) for spec in active.values()]
        invalid = [owner for owner in owners if not safe_login(owner)]
        owners = [owner for owner in owners if safe_login(owner)]
        if invalid and not owners and not include_authenticated:
            return [
                result(
                    spec,
                    "warn",
                    "medium",
                    "GitHub owner names in the config are invalid.",
                    {"owners": invalid[:20]},
                    "Use GitHub logins made of letters, digits, and hyphens.",
                )
                for spec in active.values()
            ]
        client, client_error = _client(ctx)
        if client is None:
            reason = client_error or "Neither gh nor GITHUB_TOKEN is available."
            remediation = "Authenticate gh, or export GITHUB_TOKEN with repository read access. The token is not read from the config file."
            return [skipped(spec, reason, remediation) for spec in active.values()]
        try:
            repos = client.list_repositories(owners, include_authenticated)
        except GitHubError as exc:
            return [
                result(
                    spec,
                    "warn",
                    "medium",
                    "GitHub repository list could not be read.",
                    {"error": str(exc)[:180], "source": getattr(client, "source", "")},
                    "Confirm gh auth or GITHUB_TOKEN and re-run. This check only sends GET requests.",
                )
                for spec in active.values()
            ]
        if owners and not include_authenticated:
            allowed = set(owners)
            repos = [repo for repo in repos if repo["full_name"].split("/", 1)[0] in allowed]
        ignored = {str(name) for name in (dig(ctx.config, "github_repos.ignore_repos", []) or [])}
        repos = [repo for repo in repos if repo["full_name"] not in ignored]
        repos.sort(key=lambda item: item["full_name"])
        cap = _positive(dig(ctx.config, "github_repos.max_repos", 100), 100, 1000)
        truncated = len(repos) > cap
        repos = repos[:cap]
        findings = []
        if "github.visibility" in active:
            findings.append(_visibility(active["github.visibility"], ctx, repos, truncated, invalid))
        if "github.secrets" in active:
            findings.append(_secrets(active["github.secrets"], ctx, client, repos, truncated))
        return findings


def _targets(ctx: Any) -> tuple[list[str], bool]:
    raw = dig(ctx.config, "github_repos.owners", []) or []
    owners = []
    if isinstance(raw, list):
        owners = [str(item).strip() for item in raw if str(item).strip()]
    include_authenticated = bool(dig(ctx.config, "github_repos.scan_authenticated_user", False))
    return owners, include_authenticated


def _client(ctx: Any) -> tuple[Any, Optional[str]]:
    injected = getattr(ctx, "github", None)
    if injected is not None:
        return injected, None
    timeout = _positive(dig(ctx.config, "github_repos.timeout", 20), 20, 120)
    api_url = str(dig(ctx.config, "github_repos.api_url", "https://api.github.com") or "https://api.github.com")
    return resolve_client(ctx.host, api_url, timeout)


def _positive(value: Any, default: int, ceiling: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    if number < 1:
        number = default
    return min(number, ceiling)


def _visibility(spec: CheckSpec, ctx: Any, repos: list[dict[str, str]], truncated: bool, invalid: list[str]) -> Any:
    current = {repo["full_name"]: {"visibility": repo["visibility"]} for repo in repos}
    previous = None
    if ctx.state is not None:
        previous = section_items(ctx.state.section("github_visibility"))
        ctx.state.put("github_visibility", current)
    details: dict[str, Any] = {
        "repositories": len(current),
        "truncated": truncated,
        "invalid_owners": invalid[:20],
        "public": sum(1 for repo in repos if repo["visibility"] == "public"),
        "private": sum(1 for repo in repos if repo["visibility"] == "private"),
        "internal": sum(1 for repo in repos if repo["visibility"] == "internal"),
    }
    if ctx.state is None:
        return result(
            spec,
            "info",
            "info",
            f"{len(current)} GitHub repositories listed. Drift detection is off until --state-dir is set.",
            details,
            "Pass --state-dir so a later run can detect a private repository becoming public.",
        )
    if previous is None:
        return result(spec, "info", "info", f"GitHub visibility baseline initialized with {len(current)} repositories.", details)
    flips = []
    new_public = []
    for name, item in current.items():
        old = previous.get(name)
        visibility = item["visibility"]
        if not isinstance(old, dict):
            if visibility == "public":
                new_public.append(name)
            continue
        old_visibility = str(old.get("visibility") or "")
        if old_visibility in {"private", "internal"} and visibility == "public":
            flips.append({"repository": name, "from": old_visibility, "to": "public"})
    removed = sorted(set(previous) - set(current))
    details["flips"] = flips
    details["new_public"] = new_public[:30]
    details["removed"] = removed[:30]
    if flips:
        private_flip = any(item["from"] == "private" for item in flips)
        severity = "critical" if private_flip else "high"
        names = ", ".join(item["repository"] for item in flips[:8])
        return result(
            spec,
            "fail",
            severity,
            f"{len(flips)} repository(ies) became public: {names}.",
            details,
            "Return the repository to private, rotate any credential that was committed, and review access during the public window.",
        )
    if new_public:
        names = ", ".join(new_public[:8])
        return result(
            spec,
            "warn",
            "low",
            f"{len(new_public)} new public repository(ies): {names}.",
            details,
            "Confirm the new public repository was intended.",
        )
    if removed and not flips:
        return result(spec, "info", "low", f"{len(removed)} repository(ies) are no longer listed.", details)
    return result(spec, "pass", "info", "No repository changed from private or internal to public.", details)


def _secrets(spec: CheckSpec, ctx: Any, client: Any, repos: list[dict[str, str]], truncated: bool) -> Any:
    hours = _positive(dig(ctx.config, "github_repos.lookback_hours", 48), 48, 720)
    limit = _positive(dig(ctx.config, "github_repos.max_commits_per_repo", 30), 30, 200)
    extra, pattern_errors = compile_extra(dig(ctx.config, "github_repos.extra_patterns", []))
    patterns = builtin_patterns() + extra
    since = isoformat(ctx.now - timedelta(hours=hours))
    previous = None
    if ctx.state is not None:
        previous = section_items(ctx.state.section("github_heads"))
    heads: dict[str, Any] = {}
    hits: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    scanned_commits = 0
    for repo in repos:
        name = repo["full_name"]
        old = previous.get(name) if isinstance(previous, dict) else None
        stop = str(old.get("head")) if isinstance(old, dict) and old.get("head") else None
        try:
            commits = client.recent_commits(name, since, stop, limit)
        except GitHubError as exc:
            errors.append({"repository": name, "error": str(exc)[:180]})
            if isinstance(old, dict):
                heads[name] = {"head": old.get("head") or ""}
            continue
        finished = True
        for commit in commits:
            sha = str(commit.get("sha") or "")
            scanned_commits += 1
            try:
                files = client.commit_files(name, sha)
            except GitHubError as exc:
                errors.append({"repository": name, "sha": sha, "error": str(exc)[:180]})
                finished = False
                break
            for item in files:
                filename = str(item.get("filename") or "")
                status = str(item.get("status") or "")
                patch = item.get("patch") if isinstance(item.get("patch"), str) else ""
                if len(patch) > 200_000:
                    patch = patch[:200_000]
                found: list[dict[str, Any]] = []
                if status in _ADDED:
                    name_hit = filename_hit(filename)
                    if name_hit:
                        found.append(name_hit)
                found.extend(scan_text(patch, patterns, limit=10))
                for hit in found:
                    hits.append(
                        {
                            "repository": name,
                            "sha": sha,
                            "path": filename,
                            "pattern": hit["pattern"],
                            "severity": hit["severity"],
                            "description": hit["description"],
                            "line": hit.get("line"),
                            "redacted": hit["redacted"],
                        }
                    )
                    if len(hits) >= 40:
                        finished = False
                        break
                if len(hits) >= 40:
                    break
            if not finished:
                break
        if finished and commits:
            heads[name] = {"head": commits[0]["sha"]}
        elif isinstance(old, dict):
            heads[name] = {"head": old.get("head") or ""}
        elif finished:
            heads[name] = {"head": ""}
    if ctx.state is not None:
        ctx.state.put("github_heads", heads)
    details = {
        "repositories": len(repos),
        "commits": scanned_commits,
        "lookback_hours": hours,
        "since": since,
        "truncated": truncated,
        "matches": hits,
        "errors": errors[:20],
        "pattern_errors": pattern_errors[:20],
        "source": getattr(client, "source", ""),
    }
    if hits:
        severity = max((hit["severity"] for hit in hits), key=lambda item: SEVERITY_RANK.get(item, 0))
        status = "fail" if severity in {"high", "critical"} else "warn"
        return result(
            spec,
            status,
            severity,
            f"{len(hits)} redacted secret indicator(s) in recent commits.",
            details,
            "Revoke the credential, remove it from repository history, and rotate it. This report stores only a four-character prefix.",
        )
    if errors or pattern_errors:
        return result(
            spec,
            "warn",
            "medium" if errors else "low",
            "Secret scan finished with API or pattern errors and no matches.",
            details,
            "Fix the extra regular expressions or the GitHub API error and re-run.",
        )
    summary = f"No secret indicators in {scanned_commits} recent commit(s)."
    if ctx.state is not None and previous is None:
        summary = f"Commit baseline initialized. {summary}"
    return result(spec, "pass", "info", summary, details)
