"""Updates, reboot flag, disk and memory pressure, and SUID drift."""

from __future__ import annotations

import hashlib
from typing import Any, Optional

from secops_audit.checks.base import CheckModule, by_id, prefer, result, skipped
from secops_audit.config import dig, threshold
from secops_audit.models import CheckSpec
from secops_audit.parsers.packages import parse_apt_simulation, parse_reboot_packages, parse_updates_available
from secops_audit.state import diff_maps, section_items

MODULE = "system_hygiene"
_TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")

SPECS = [
    CheckSpec("hygiene.updates", MODULE, "Pending OS updates, with security updates called out.", root_recommended=True, min_profile="quick"),
    CheckSpec("hygiene.reboot", MODULE, "Reboot-required flag.", min_profile="quick"),
    CheckSpec("hygiene.disk", MODULE, "Disk space pressure.", min_profile="quick"),
    CheckSpec("hygiene.inodes", MODULE, "Inode pressure.", min_profile="quick"),
    CheckSpec("hygiene.memory", MODULE, "Memory pressure from MemAvailable.", min_profile="quick"),
    CheckSpec("hygiene.suid", MODULE, "SUID/SGID inventory, unsafe locations, and drift.", min_profile="standard"),
]


def _pct_status(value: float, warn_at: float, fail_at: float) -> tuple[str, str]:
    if value >= fail_at:
        return "fail", "high"
    if value >= warn_at:
        return "warn", "medium"
    return "pass", "info"


class HygieneModule(CheckModule):
    name = MODULE
    description = "Pending updates, reboot flag, resource pressure, and SUID/SGID drift."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        out = []
        if "hygiene.updates" in active:
            out.append(_updates(active["hygiene.updates"], ctx))
        if "hygiene.reboot" in active:
            out.append(_reboot(active["hygiene.reboot"], ctx))
        if "hygiene.disk" in active or "hygiene.inodes" in active:
            usages = _usages(ctx)
            if "hygiene.disk" in active:
                out.append(_capacity(active["hygiene.disk"], ctx, usages, "used_pct", "disk_used_pct_warn", "disk_used_pct_fail", "disk"))
            if "hygiene.inodes" in active:
                out.append(_capacity(active["hygiene.inodes"], ctx, usages, "inode_used_pct", "inode_used_pct_warn", "inode_used_pct_fail", "inode"))
        if "hygiene.memory" in active:
            out.append(_memory(active["hygiene.memory"], ctx))
        if "hygiene.suid" in active:
            out.append(_suid(active["hygiene.suid"], ctx))
        return out


def _updates(spec: CheckSpec, ctx: Any) -> Any:
    text = ctx.host.read_text("/var/lib/update-notifier/updates-available")
    source = "update-notifier"
    parsed: Optional[dict[str, Any]] = None
    if text:
        parsed = parse_updates_available(text)
        parsed["security_packages"] = []
    elif ctx.host.which("apt-get"):
        result_cmd = ctx.host.run(["apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"], timeout=60)
        if result_cmd.stdout.strip():
            parsed = parse_apt_simulation(result_cmd.stdout)
            source = "apt-get -s upgrade"
    if parsed is None:
        return skipped(spec, "Pending updates could not be read from update-notifier or apt-get.", "Install apt or run the audit where /var/lib/update-notifier is updated by the unattended notifier.")
    upgraded = int(parsed.get("upgraded") or 0)
    security = int(parsed.get("security") or 0)
    details = {"source": source, "upgraded": upgraded, "security": security, "security_packages": (parsed.get("security_packages") or [])[:30]}
    if security > 0:
        return result(spec, "warn", "medium", f"{security} security update(s) pending ({upgraded} package upgrade(s) total).", details, "Apply security updates during the next maintenance window and reboot if the kernel or libc changed.")
    if upgraded > 0:
        return result(spec, "info", "low", f"{upgraded} non-security update(s) pending.", details, "Apply them in the normal patch window.")
    return result(spec, "pass", "info", "No pending package upgrades were reported.", details)


def _reboot(spec: CheckSpec, ctx: Any) -> Any:
    if not ctx.host.exists("/var/run/reboot-required") and not ctx.host.exists("/run/reboot-required"):
        return result(spec, "pass", "info", "No reboot-required flag is set.", {})
    pkgs = ctx.host.read_text("/var/run/reboot-required.pkgs") or ctx.host.read_text("/run/reboot-required.pkgs")
    details = {"packages": parse_reboot_packages(pkgs)[:40]}
    return result(spec, "warn", "medium", "A reboot is required.", details, "Reboot the host after confirming the pending updates are expected.")


def _usages(ctx: Any) -> list[dict[str, Any]]:
    paths = [str(path) for path in (dig(ctx.config, "system_hygiene.disk_paths", ["/"]) or ["/"])]
    rows = []
    for path in paths:
        usage = ctx.host.disk_usage(path)
        if usage:
            rows.append(usage)
    return rows


def _capacity(spec: CheckSpec, ctx: Any, usages: list[dict[str, Any]], field: str, warn_key: str, fail_key: str, kind: str) -> Any:
    if not usages:
        return skipped(spec, "Disk statistics were not available.")
    warn_at = float(threshold(ctx.config, warn_key, 90) or 90)
    fail_at = float(threshold(ctx.config, fail_key, 97) or 97)
    status, severity = "pass", "info"
    worst = None
    for usage in usages:
        value = float(usage.get(field) or 0)
        new_status, new_severity = _pct_status(value, warn_at, fail_at)
        status, severity = prefer(status, severity, new_status, new_severity)
        if worst is None or value > worst:
            worst = value
    details = {"paths": usages, "warn_at": warn_at, "fail_at": fail_at}
    if status == "pass":
        return result(spec, "pass", "info", f"{kind.capitalize()} usage is {worst:.1f}%.", details)
    return result(spec, status, severity, f"{kind.capitalize()} usage reached {worst:.1f}%.", details, "Free space before the filesystem fills. A full disk breaks logging and updates.")


def _memory(spec: CheckSpec, ctx: Any) -> Any:
    memory = ctx.host.memory()
    if not memory or "MemTotal" not in memory:
        return skipped(spec, "Memory statistics were not available from /proc/meminfo.")
    total = int(memory["MemTotal"])
    available = int(memory.get("MemAvailable", memory.get("MemFree", 0)))
    if total <= 0:
        return skipped(spec, "MemTotal was zero.")
    used_pct = (total - available) / total * 100.0
    warn_at = float(threshold(ctx.config, "memory_used_pct_warn", 90) or 90)
    fail_at = float(threshold(ctx.config, "memory_used_pct_fail", 97) or 97)
    status, severity = _pct_status(used_pct, warn_at, fail_at)
    details = {"used_pct": round(used_pct, 1), "total_kb": total, "available_kb": available, "warn_at": warn_at, "fail_at": fail_at}
    if status == "pass":
        return result(spec, "pass", "info", f"Memory use is {used_pct:.1f}%.", details)
    return result(spec, status, severity, f"Memory use is {used_pct:.1f}%.", details, "Identify the process using the memory before the host starts the OOM killer.")


def _suid(spec: CheckSpec, ctx: Any) -> Any:
    paths = [str(path) for path in dig(ctx.config, "system_hygiene.suid_paths", []) or []]
    for extra in ("/tmp", "/var/tmp", "/dev/shm"):
        if extra not in paths:
            paths.append(extra)
    max_files = int(dig(ctx.config, "system_hygiene.suid_max_files", 4000) or 4000)
    items: dict[str, Any] = {}
    unsafe = []
    for root in paths:
        if not ctx.host.is_dir(root):
            continue
        for info in ctx.host.walk(root, max_files=max_files, max_depth=8):
            if info.is_symlink or not (info.is_suid or info.is_sgid):
                continue
            record: dict[str, Any] = {
                "mode": format(info.mode & 0o7777, "04o"),
                "uid": info.uid,
                "gid": info.gid,
                "size": info.size,
                "suid": info.is_suid,
                "sgid": info.is_sgid,
            }
            if info.size <= 20_000_000:
                data = ctx.host.read_bytes(info.path, max_bytes=20_000_000)
                if data is not None and len(data) == info.size:
                    record["sha256"] = hashlib.sha256(data).hexdigest()
            items[info.path] = record
            if info.is_world_writable or info.path.startswith(_TMP_PREFIXES):
                unsafe.append(info.path)
            if len(items) >= max_files:
                break
    previous = None
    diff = None
    if ctx.state is not None:
        previous = section_items(ctx.state.section("suid"))
        ctx.state.put("suid", items)
        if previous is not None:
            diff = diff_maps(previous, items)
    details: dict[str, Any] = {"count": len(items), "unsafe": unsafe[:30]}
    status, severity = "pass", "info"
    summary = f"{len(items)} SUID/SGID file(s)."
    remediation = ""
    if unsafe:
        status, severity = prefer(status, severity, "fail", "critical" if any(path.startswith(_TMP_PREFIXES) for path in unsafe) else "high")
        summary = f"{len(unsafe)} SUID/SGID file(s) are world-writable or under a temporary directory."
        remediation = "Remove SUID from files in temporary directories and from any world-writable binary."
    if diff and (diff["added"] or diff["changed"]):
        added = diff["added"]
        if added and not unsafe:
            status, severity = prefer(status, severity, "warn", "medium")
            summary = f"New SUID/SGID file(s): {', '.join(added[:8])}."
            remediation = remediation or "Confirm the new SUID binary is from a package update."
        details["diff"] = {"added": diff["added"][:30], "removed": diff["removed"][:30], "changed": diff["changed"][:30]}
    elif diff and diff["removed"] and status == "pass":
        status, severity = "info", "low"
        summary = f"SUID/SGID files removed: {', '.join(diff['removed'][:8])}."
        details["diff"] = diff
    elif previous is None and ctx.state is not None and status == "pass":
        return result(spec, "info", "info", f"SUID baseline initialized with {len(items)} file(s).", details)
    elif ctx.state is None and status == "pass":
        summary += " Drift detection is off until --state-dir is set."
    return result(spec, status, severity, summary, details, remediation)
