"""Fileless execution, temp ELF files, suspicious processes, and package integrity."""

from __future__ import annotations

from typing import Any

from secops_audit.checks.base import CheckModule, by_id, prefer, result, skipped
from secops_audit.config import dig
from secops_audit.facts import processes
from secops_audit.indicators import SUSPICIOUS_COMMANDS, compile_patterns, match_text, worst_match
from secops_audit.models import PROFILE_RANK, CheckSpec
from secops_audit.state import section_items
from secops_audit.util import clip

MODULE = "intrusion_indicators"

SPECS = [
    CheckSpec("intrusion.deleted_exe", MODULE, "Processes whose executable is deleted or a memfd.", min_profile="quick"),
    CheckSpec("intrusion.process_patterns", MODULE, "Process command lines matching reverse-shell or miner indicators.", min_profile="quick"),
    CheckSpec("intrusion.tmp_elf", MODULE, "ELF files and hidden executables in temporary directories.", min_profile="standard"),
    CheckSpec("intrusion.login_accounting", MODULE, "utmp, wtmp, btmp, and lastlog presence, mode, and size drift.", root_recommended=True, min_profile="standard"),
    CheckSpec("intrusion.debsums", MODULE, "debsums verification of installed package files.", root_recommended=True, min_profile="deep"),
]


def _deleted(exe: str) -> bool:
    lowered = exe.lower()
    return "(deleted)" in lowered or lowered.startswith("memfd:") or "/memfd:" in lowered


class IntrusionModule(CheckModule):
    name = MODULE
    description = "Deleted executables, temp ELF files, suspicious processes, login accounting, and debsums."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        if dig(ctx.config, "intrusion.run_debsums", False) is True:
            active["intrusion.debsums"] = by_id(self.specs())["intrusion.debsums"]
        out = []
        if "intrusion.deleted_exe" in active or "intrusion.process_patterns" in active:
            procs = processes(ctx)
            if "intrusion.deleted_exe" in active:
                out.append(_deleted_exe(active["intrusion.deleted_exe"], procs))
            if "intrusion.process_patterns" in active:
                out.append(_patterns(active["intrusion.process_patterns"], ctx, procs))
        if "intrusion.tmp_elf" in active:
            out.append(_tmp_elf(active["intrusion.tmp_elf"], ctx))
        if "intrusion.login_accounting" in active:
            out.append(_accounting(active["intrusion.login_accounting"], ctx))
        if "intrusion.debsums" in active:
            out.append(_debsums(active["intrusion.debsums"], ctx))
        return out


def _own_tool(proc: Any) -> bool:
    text = f"{proc.cmdline} {proc.comm} {proc.exe or ''}"
    return "secops_audit" in text or "secops-audit" in text


def _deleted_exe(spec: CheckSpec, procs: list[Any]) -> Any:
    hits = []
    for proc in procs:
        if _own_tool(proc) or not proc.exe:
            continue
        if _deleted(proc.exe):
            hits.append({"pid": proc.pid, "uid": proc.uid, "exe": clip(proc.exe, 180), "cmdline": clip(proc.cmdline, 180), "comm": proc.comm})
    if hits:
        return result(spec, "fail", "high", f"{len(hits)} process(es) are running a deleted or memfd executable.", {"processes": hits[:30]}, "Identify the process owner and binary. A deleted executable still mapped in /proc is a common fileless persistence technique.")
    return result(spec, "pass", "info", "No deleted or memfd executables are mapped.", {"processes": []})


def _patterns(spec: CheckSpec, ctx: Any, procs: list[Any]) -> Any:
    extra = dig(ctx.config, "intrusion.extra_process_patterns", []) or []
    ignore = set(dig(ctx.config, "intrusion.ignore_process_patterns", []) or [])
    patterns = list(SUSPICIOUS_COMMANDS)
    if isinstance(extra, list):
        for index, item in enumerate(extra):
            if isinstance(item, str):
                patterns.append({"id": f"extra-{index+1}", "pattern": item, "severity": "high", "description": "Configured process pattern"})
            elif isinstance(item, dict) and item.get("pattern"):
                patterns.append(
                    {
                        "id": str(item.get("id") or f"extra-{index+1}"),
                        "pattern": str(item["pattern"]),
                        "severity": str(item.get("severity") or "high"),
                        "description": str(item.get("description") or "Configured process pattern"),
                    }
                )
    compiled, errors = compile_patterns(patterns)
    hits = []
    for proc in procs:
        if _own_tool(proc):
            continue
        text = " ".join(part for part in (proc.cmdline, proc.comm, proc.exe or "") if part)
        matched = match_text(text, compiled, ignore=ignore)
        if matched:
            hits.append({"pid": proc.pid, "uid": proc.uid, "cmdline": clip(proc.cmdline or proc.comm, 180), "matches": matched})
    details = {"processes": hits[:30], "pattern_errors": errors}
    if not hits:
        summary = "No suspicious process command lines."
        if errors:
            summary = "No suspicious process command lines. Some configured patterns did not compile."
            return result(spec, "warn", "low", summary, details, "Fix the extra process patterns in the config.")
        return result(spec, "pass", "info", summary, details)
    severity = worst_match([item for hit in hits for item in hit["matches"]]) or "high"
    status = "fail" if severity in {"high", "critical"} else "warn"
    return result(spec, status, severity, f"{len(hits)} process(es) match suspicious command patterns.", details, "Confirm the process is expected. End it and remove its startup path if it is not.")


def _tmp_elf(spec: CheckSpec, ctx: Any) -> Any:
    paths = [str(path) for path in dig(ctx.config, "intrusion.tmp_paths", []) or []]
    max_files = int(dig(ctx.config, "intrusion.max_tmp_files", 5000) or 5000)
    elfs = []
    hidden = []
    seen = 0
    for root in paths:
        if not ctx.host.is_dir(root):
            continue
        for info in ctx.host.walk(root, max_files=max_files, max_depth=6):
            seen += 1
            if info.is_symlink or info.size <= 0:
                continue
            magic = ctx.host.read_prefix(info.path, 4)
            is_elf = magic == b"\x7fELF"
            is_hidden = info.name.startswith(".")
            row = {"path": info.path, "mode": format(info.mode & 0o7777, "04o"), "size": info.size, "uid": info.uid}
            if is_elf:
                elfs.append(row)
            elif is_hidden and info.is_executable:
                hidden.append(row)
            if seen >= max_files:
                break
    details = {"elf": elfs[:30], "hidden_executable": hidden[:30], "scanned": seen}
    status, severity = "pass", "info"
    summary = "No ELF files or hidden executables in temporary directories."
    remediation = ""
    if elfs:
        status, severity = prefer(status, severity, "fail", "high")
        summary = f"{len(elfs)} ELF file(s) under temporary directories."
        remediation = "Remove unexpected ELF files from /tmp, /var/tmp, and /dev/shm after identifying the process that wrote them."
    if hidden:
        status, severity = prefer(status, severity, "warn", "medium")
        if not elfs:
            summary = f"{len(hidden)} hidden executable(s) under temporary directories."
        remediation = remediation or "Review hidden executables in temporary directories."
    return result(spec, status, severity, summary, details, remediation)


def _accounting(spec: CheckSpec, ctx: Any) -> Any:
    paths = [str(path) for path in dig(ctx.config, "intrusion.login_accounting_paths", []) or []]
    rows = []
    important_missing = []
    for path in paths:
        st = ctx.host.file_stat(path)
        if st is None:
            if path.endswith(("wtmp", "lastlog")):
                important_missing.append(path)
            continue
        rows.append(
            {
                "path": path,
                "mode": st.mode_octal,
                "size": st.size,
                "mtime": st.mtime,
                "world_writable": st.is_world_writable,
                "uid": st.uid,
            }
        )
    items = {row["path"]: {"size": row["size"], "mode": row["mode"]} for row in rows}
    previous = None
    diff = None
    if ctx.state is not None:
        previous = section_items(ctx.state.section("login_accounting"))
        ctx.state.put("login_accounting", items)
        if previous is not None:
            from secops_audit.state import diff_maps

            diff = diff_maps(previous, items)
    status, severity = "pass", "info"
    notes = []
    if not rows and important_missing:
        status, severity = "warn", "medium"
        notes.append("wtmp or lastlog is missing")
    for row in rows:
        if row["world_writable"]:
            status, severity = prefer(status, severity, "fail", "high")
            notes.append(f"{row['path']} is world-writable")
        name = row["path"].rsplit("/", 1)[-1]
        if name in {"wtmp", "btmp", "lastlog"} and row["size"] == 0:
            status, severity = prefer(status, severity, "warn", "medium")
            notes.append(f"{row['path']} is empty")
        if row["mtime"] > ctx.now.timestamp() + 86400:
            status, severity = prefer(status, severity, "warn", "medium")
            notes.append(f"{row['path']} has a future timestamp")
    if previous and diff:
        for path in diff["changed"]:
            old = previous.get(path) or {}
            new = items.get(path) or {}
            old_size = int(old.get("size") or 0)
            new_size = int(new.get("size") or 0)
            if old_size > 0 and new_size == 0:
                status, severity = prefer(status, severity, "fail", "high")
                notes.append(f"{path} was cleared")
            elif old_size > 4096 and new_size < old_size * 0.1:
                status, severity = prefer(status, severity, "warn", "medium")
                notes.append(f"{path} shrank sharply")
    details = {"files": rows, "notes": notes, "missing_important": important_missing}
    if previous is None and ctx.state is not None and status == "pass":
        return result(spec, "info", "info", "Login-accounting baseline initialized.", details)
    if not notes and status == "pass":
        summary = "Login accounting files look intact."
        if ctx.state is None:
            summary += " Drift detection is off until --state-dir is set."
        return result(spec, "pass", "info", summary, details)
    remediation = "Restore login accounting permissions and investigate a sudden truncation of wtmp or lastlog."
    summary = "; ".join(notes[:4]) or "Login accounting needs review."
    return result(spec, status, severity, summary, details, remediation)


def _debsums(spec: CheckSpec, ctx: Any) -> Any:
    if PROFILE_RANK[ctx.profile] < PROFILE_RANK["deep"] and dig(ctx.config, "intrusion.run_debsums", False) is not True:
        return skipped(spec, "debsums runs in the deep profile, or when intrusion.run_debsums is true.")
    if not ctx.host.which("debsums"):
        return skipped(spec, "debsums is not installed.", "Install the debsums package to verify packaged file checksums.")
    result_cmd = ctx.host.run(["debsums", "-c"], timeout=180)
    changed = []
    for line in (result_cmd.stdout or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if stripped.startswith("/") or "changed" in lowered or "missing file" in lowered or "failed" in lowered:
            changed.append(stripped[:200])
    details = {"changed": changed[:50], "returncode": result_cmd.returncode}
    if changed:
        return result(spec, "fail", "high", f"debsums reported {len(changed)} changed or missing packaged file(s).", details, "Reinstall the affected packages after confirming the changes were not made by an administrator.")
    if result_cmd.returncode not in {0, None} and not result_cmd.stdout.strip():
        return skipped(spec, clip(result_cmd.stderr or "debsums failed", 200))
    return result(spec, "pass", "info", "debsums found no changed packaged files.", details)
