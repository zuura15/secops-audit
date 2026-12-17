"""Stateful drift checks for accounts, startup files, and kernel modules."""

from __future__ import annotations

import hashlib
from typing import Any, Optional

from secops_audit.checks.base import CheckModule, by_id, prefer, result, skipped
from secops_audit.config import dig
from secops_audit.facts import accounts, kernel_modules
from secops_audit.indicators import ROOTKIT_MODULES, SUSPICIOUS_COMMANDS, compile_patterns, match_text, worst_match
from secops_audit.models import CheckSpec
from secops_audit.parsers.accounts import NON_LOGIN_SHELLS, privileged_memberships
from secops_audit.state import diff_maps, section_items

MODULE = "persistence"
_HIGH_GROUPS = {"docker", "disk", "shadow"}

SPECS = [
    CheckSpec("persist.passwd", MODULE, "Drift in /etc/passwd, with extra weight on new uid 0 accounts.", min_profile="quick"),
    CheckSpec("persist.group", MODULE, "Drift in /etc/group, especially sudo, wheel, docker, disk, and shadow.", min_profile="quick"),
    CheckSpec("persist.hosts", MODULE, "Drift in /etc/hosts.", min_profile="quick"),
    CheckSpec("persist.ld_preload", MODULE, "Non-empty ld.so.preload and drift of that file.", min_profile="quick"),
    CheckSpec("persist.kernel_modules", MODULE, "Loaded kernel module drift and known rootkit names.", min_profile="quick"),
    CheckSpec("persist.crontab", MODULE, "Cron file drift and commands that download or decode into a shell.", min_profile="standard"),
    CheckSpec("persist.systemd", MODULE, "Drift and suspicious ExecStart lines under /etc/systemd/system.", min_profile="standard"),
]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record(ctx: Any, path: str) -> Optional[dict[str, Any]]:
    st = ctx.host.file_stat(path)
    if st is None or not st.is_file:
        return None
    if st.is_symlink:
        return {"symlink": True, "mode": st.mode_octal, "size": st.size}
    data = ctx.host.read_bytes(path, max_bytes=1_000_000)
    if data is None:
        return {"readable": False, "mode": st.mode_octal, "size": st.size}
    return {"sha256": _sha256(data), "mode": st.mode_octal, "size": st.size, "readable": True}


def _collect_paths(ctx: Any, roots: list[str], max_files: int) -> dict[str, Any]:
    items: dict[str, Any] = {}
    for root in roots:
        if ctx.host.is_file(root):
            record = _record(ctx, root)
            if record is not None:
                items[root] = record
            continue
        if not ctx.host.is_dir(root):
            continue
        for info in ctx.host.walk(root, max_files=max_files, max_depth=6):
            if info.is_symlink:
                items[info.path] = {"symlink": True, "mode": format(info.mode & 0o7777, "04o"), "size": info.size}
                continue
            record = _record(ctx, info.path)
            if record is not None:
                items[info.path] = record
            if len(items) >= max_files:
                return items
    return items


def _texts(ctx: Any, items: dict[str, Any]) -> list[tuple[str, str]]:
    found = []
    for path, record in items.items():
        if not record.get("readable", True) or record.get("symlink"):
            continue
        text = ctx.host.read_text(path, max_bytes=200_000)
        if text:
            found.append((path, text))
    return found


class PersistenceModule(CheckModule):
    name = MODULE
    description = "Baseline and diff accounts, hosts, preload, cron, systemd units, and kernel modules."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        patterns, pattern_errors = compile_patterns(SUSPICIOUS_COMMANDS)
        out = []
        if "persist.passwd" in active:
            out.append(_passwd(active["persist.passwd"], ctx))
        if "persist.group" in active:
            out.append(_group(active["persist.group"], ctx))
        if "persist.hosts" in active:
            out.append(_hosts(active["persist.hosts"], ctx))
        if "persist.ld_preload" in active:
            out.append(_preload(active["persist.ld_preload"], ctx))
        if "persist.kernel_modules" in active:
            out.append(_modules(active["persist.kernel_modules"], ctx))
        if "persist.crontab" in active:
            out.append(_startup_files(active["persist.crontab"], ctx, "crontab", _cron_roots(ctx), patterns, pattern_errors))
        if "persist.systemd" in active:
            out.append(_startup_files(active["persist.systemd"], ctx, "systemd", [str(dig(ctx.config, "persistence.systemd_path", "/etc/systemd/system"))], patterns, pattern_errors))
        return out


def _remember(ctx: Any, name: str, items: dict[str, Any]) -> tuple[Optional[dict[str, Any]], dict[str, Any]]:
    if ctx.state is None:
        return None, {}
    previous = section_items(ctx.state.section(name))
    ctx.state.put(name, items)
    if previous is None:
        return None, {"baseline": "initialized"}
    return previous, {"baseline": "compared", "diff": diff_maps(previous, items)}


def _passwd(spec: CheckSpec, ctx: Any) -> Any:
    info = accounts(ctx)
    if info["passwd_status"] == "denied":
        return skipped(spec, "/etc/passwd is not readable.")
    if info["passwd_status"] != "ok":
        return result(spec, "fail", "high", "/etc/passwd is missing.", {}, "Restore the account file from a known-good backup.")
    users = info["users"]
    previous, meta = _remember(ctx, "passwd", users)
    details: dict[str, Any] = {"users": len(users), **meta}
    if previous is None and ctx.state is not None:
        return result(spec, "info", "info", f"Passwd baseline initialized with {len(users)} accounts.", details)
    if previous is None:
        return result(spec, "info", "info", f"{len(users)} accounts in /etc/passwd. Drift detection is off until --state-dir is set.", details)
    diff = meta["diff"]
    status, severity = "pass", "info"
    summary = "No account drift."
    remediation = ""
    for name in diff["added"]:
        uid = str(users.get(name, {}).get("uid"))
        if uid == "0":
            status, severity = prefer(status, severity, "fail", "critical")
            summary = f"New uid 0 account {name}."
            remediation = "Remove the unexpected uid 0 account if it was not approved."
        else:
            status, severity = prefer(status, severity, "warn", "medium")
            if severity != "critical":
                summary = f"New account(s): {', '.join(diff['added'][:8])}."
            remediation = remediation or "Confirm each new account with the system owner."
    for name in diff["changed"]:
        old = previous.get(name, {})
        new = users.get(name, {})
        if str(new.get("uid")) == "0" and str(old.get("uid")) != "0":
            status, severity = prefer(status, severity, "fail", "critical")
            summary = f"Account {name} changed to uid 0."
            remediation = "Revert the uid change if it was not an approved administrative action."
        elif old.get("shell") in NON_LOGIN_SHELLS and new.get("shell") not in NON_LOGIN_SHELLS:
            status, severity = prefer(status, severity, "warn", "medium")
            summary = f"Account {name} gained a login shell."
            remediation = remediation or "Confirm the shell change."
        else:
            status, severity = prefer(status, severity, "warn", "medium")
            if status == "warn" and "uid 0" not in summary and "login shell" not in summary:
                summary = f"Account fields changed: {', '.join(diff['changed'][:8])}."
    if diff["removed"] and status == "pass":
        status, severity = "info", "low"
        summary = f"Accounts removed: {', '.join(diff['removed'][:8])}."
    return result(spec, status, severity, summary, details, remediation)


def _group(spec: CheckSpec, ctx: Any) -> Any:
    info = accounts(ctx)
    if info["group_status"] != "ok":
        return skipped(spec, "Could not read /etc/group.") if info["group_status"] == "denied" else result(spec, "warn", "medium", "/etc/group is missing.", {})
    groups = info["groups"]
    # Lists are not stable JSON objects for diff_maps values unless sorted, which parse_group already sorts.
    stored = {name: {"gid": record["gid"], "members": list(record["members"])} for name, record in groups.items()}
    privileged = privileged_memberships(groups)
    previous, meta = _remember(ctx, "group", stored)
    details: dict[str, Any] = {"privileged_groups": privileged, **meta}
    if previous is None and ctx.state is not None:
        return result(spec, "info", "info", "Group baseline initialized.", details)
    if previous is None:
        return result(spec, "info", "info", "Group inventory collected. Drift detection is off until --state-dir is set.", details)
    diff = meta["diff"]
    status, severity = "pass", "info"
    summary = "No group drift."
    remediation = ""
    for name in diff["added"] + diff["changed"]:
        members = set(stored.get(name, {}).get("members") or [])
        old_members = set((previous.get(name) or {}).get("members") or [])
        fresh = sorted(members - old_members)
        if not fresh and name in diff["added"]:
            fresh = sorted(members)
        if name in _HIGH_GROUPS and fresh:
            status, severity = prefer(status, severity, "fail", "high")
            summary = f"New member(s) of {name}: {', '.join(fresh)}."
            remediation = "Membership of docker, disk, or shadow is equivalent to broad administrative access. Remove unapproved members."
        elif name in {"sudo", "wheel", "admin"} and fresh:
            status, severity = prefer(status, severity, "warn", "medium")
            if severity != "high":
                summary = f"New privileged group member(s) in {name}: {', '.join(fresh)}."
            remediation = remediation or "Confirm the new sudo or wheel membership."
        elif name in diff["changed"] or name in diff["added"]:
            status, severity = prefer(status, severity, "info", "low")
            if status == "info":
                summary = f"Group changes: {', '.join((diff['added'] + diff['changed'])[:8])}."
    if status == "pass" and diff["removed"]:
        status, severity = "info", "low"
        summary = f"Groups or members removed: {', '.join(diff['removed'][:8])}."
    return result(spec, status, severity, summary, details, remediation)


def _hosts(spec: CheckSpec, ctx: Any) -> Any:
    info = accounts(ctx)
    if info["hosts_status"] != "ok":
        return skipped(spec, "Could not read /etc/hosts.") if info["hosts_status"] == "denied" else result(spec, "warn", "medium", "/etc/hosts is missing.", {})
    items = {"lines": info["hosts"]}
    previous, meta = _remember(ctx, "hosts", items)
    details = {"count": len(info["hosts"]), **meta}
    if previous is None and ctx.state is not None:
        return result(spec, "info", "info", f"Hosts baseline initialized with {len(info['hosts'])} entries.", details)
    if previous is None:
        return result(spec, "info", "info", f"{len(info['hosts'])} hosts entries. Drift detection is off until --state-dir is set.", details)
    if meta["diff"]["added"] or meta["diff"]["removed"] or meta["diff"]["changed"]:
        return result(spec, "warn", "medium", "/etc/hosts changed since the baseline.", details, "Review the new names and addresses. Unexpected entries can redirect service traffic.")
    return result(spec, "pass", "info", "No /etc/hosts drift.", details)


def _preload_body(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    return lines


def _preload(spec: CheckSpec, ctx: Any) -> Any:
    status_text, text = ctx.host.read_text_ex("/etc/ld.so.preload")
    if status_text == "missing":
        items = {"present": False, "lines": []}
        body: list[str] = []
    elif status_text == "denied":
        return skipped(spec, "/etc/ld.so.preload is not readable.", "Re-run with permission to read ld.so.preload. A non-empty file is a high-severity persistence mechanism.")
    else:
        body = _preload_body(text or "")
        items = {"present": True, "lines": body}
    previous, meta = _remember(ctx, "ld_preload", items)
    details = {**items, **meta}
    if body:
        return result(
            spec,
            "fail",
            "critical",
            "ld.so.preload loads extra shared objects.",
            details,
            "Empty the file unless a vendor has documented the library. Preload libraries run in every dynamically linked process.",
        )
    if previous is None and ctx.state is not None:
        return result(spec, "info", "info", "ld.so.preload baseline initialized (empty or absent).", details)
    if previous and (meta.get("diff") or {}).get("changed"):
        return result(spec, "info", "low", "ld.so.preload changed and is now empty.", details)
    if ctx.state is None:
        return result(spec, "pass", "info", "ld.so.preload is absent or empty. Drift detection is off until --state-dir is set.", details)
    return result(spec, "pass", "info", "ld.so.preload is absent or empty.", details)


def _modules(spec: CheckSpec, ctx: Any) -> Any:
    loaded = kernel_modules(ctx)
    if not loaded["available"]:
        return skipped(spec, "Kernel module list was not available from /proc/modules or lsmod.")
    names = list(loaded["modules"])
    items = {name: "loaded" for name in names}
    rootkits = sorted(set(names) & ROOTKIT_MODULES)
    previous, meta = _remember(ctx, "kernel_modules", items)
    details = {"count": len(names), "source": loaded["source"], "rootkits": rootkits, **meta}
    if rootkits:
        return result(spec, "fail", "critical", f"Known rootkit module name(s) loaded: {', '.join(rootkits)}.", details, "Investigate the module offline. Do not unload it until the host is isolated and the finding is confirmed.")
    if previous is None and ctx.state is not None:
        return result(spec, "info", "info", f"Kernel module baseline initialized with {len(names)} modules.", details)
    if previous is None:
        return result(spec, "info", "info", f"{len(names)} kernel modules loaded. Drift detection is off until --state-dir is set.", details)
    diff = meta["diff"]
    if diff["added"]:
        return result(spec, "warn", "medium", f"New kernel modules: {', '.join(diff['added'][:12])}.", details, "Confirm the new modules match a boot or an administrator-loaded driver.")
    if diff["removed"]:
        return result(spec, "info", "low", f"Kernel modules no longer loaded: {', '.join(diff['removed'][:12])}.", details)
    return result(spec, "pass", "info", "No kernel module drift.", details)


def _cron_roots(ctx: Any) -> list[str]:
    roots = [str(path) for path in dig(ctx.config, "persistence.cron_paths", []) or []]
    user_dir = dig(ctx.config, "persistence.user_crontab_dir", "/var/spool/cron/crontabs")
    if user_dir:
        roots.append(str(user_dir))
    return roots


def _startup_files(
    spec: CheckSpec,
    ctx: Any,
    section: str,
    roots: list[str],
    patterns: list[dict[str, Any]],
    pattern_errors: list[str],
) -> Any:
    max_files = int(dig(ctx.config, "persistence.max_files", 2000) or 2000)
    items = _collect_paths(ctx, roots, max_files)
    if section == "crontab" and ctx.host.which("crontab"):
        listed = ctx.host.run(["crontab", "-l"], timeout=15)
        if listed.returncode == 0 and listed.stdout.strip():
            data = listed.stdout.encode("utf-8", "replace")
            items["crontab:current-user"] = {"sha256": _sha256(data), "size": len(data), "readable": True, "mode": ""}
    suspicious = []
    texts = _texts(ctx, {path: record for path, record in items.items() if path != "crontab:current-user"})
    if "crontab:current-user" in items:
        listed_text = ctx.host.run(["crontab", "-l"], timeout=15).stdout
        texts.append(("crontab:current-user", listed_text))
    for path, text in texts:
        matches = match_text(text, patterns)
        if matches:
            suspicious.append({"path": path, "matches": matches})
    previous, meta = _remember(ctx, section, items)
    details = {"files": len(items), "suspicious": suspicious[:20], "pattern_errors": pattern_errors, **meta}
    status, severity = "pass", "info"
    summary = f"No suspicious {section} entries."
    remediation = ""
    if suspicious:
        severity = worst_match([item for hit in suspicious for item in hit["matches"]]) or "high"
        status = "fail" if severity in {"high", "critical"} else "warn"
        summary = f"Suspicious {section} content in {len(suspicious)} file(s)."
        remediation = "Remove unapproved startup commands and rotate any credentials that may have been exposed."
    if previous is None and ctx.state is not None and status == "pass":
        return result(spec, "info", "info", f"{section} baseline initialized with {len(items)} file(s).", details)
    if previous is None and ctx.state is None and status == "pass":
        return result(spec, "info", "info", f"{len(items)} {section} file(s) collected. Drift detection is off until --state-dir is set.", details)
    if previous is not None:
        diff = meta.get("diff") or {}
        if diff.get("added") or diff.get("changed") or diff.get("removed"):
            drift_status = "warn"
            drift_severity = "medium"
            drift_summary = f"{section} files changed since the baseline."
            status, severity = prefer(status, severity, drift_status, drift_severity)
            if status == "warn" and not suspicious:
                summary = drift_summary
                remediation = remediation or "Review added or edited startup files before the next maintenance window."
    elif status == "pass" and ctx.state is not None:
        summary = f"No {section} drift."
    return result(spec, status, severity, summary, details, remediation)
