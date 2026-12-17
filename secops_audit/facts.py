"""Cached, read-only collectors shared by the check modules."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Optional

from secops_audit.config import dig, threshold
from secops_audit.parsers.accounts import hosts_entries, parse_group, parse_passwd
from secops_audit.parsers.authlog import parse_auth_text
from secops_audit.parsers.docker import docker_unavailable_reason, extract_json_array, summarize_container
from secops_audit.parsers.firewall import parse_fail2ban_jail, parse_fail2ban_status, parse_iptables, parse_nft, parse_ufw
from secops_audit.parsers.listeners import parse_ss
from secops_audit.parsers.packages import parse_dpkg_query
from secops_audit.parsers.sshd import apply_defaults, parse_sshd_config, parse_sshd_t
from secops_audit.util import clip

DPKG_FORMAT = "${Package}\\t${Version}\\n"


def _hours(ctx: Any, name: str, default: float) -> float:
    value = threshold(ctx.config, name, default)
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def sshd_config(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("sshd")
    if cached is not None:
        return cached
    notes: list[str] = []
    if ctx.host.which("sshd"):
        result = ctx.host.run(["sshd", "-T"], timeout=20)
        if "permitrootlogin" in (result.stdout or "").lower():
            cached = {
                "available": True,
                "values": parse_sshd_t(result.stdout),
                "source": "sshd -T",
                "notes": notes,
                "error": None,
            }
            ctx.cache["sshd"] = cached
            return cached
        notes.append(clip(result.stderr or "sshd -T did not return a configuration", 200))
    status, text = ctx.host.read_text_ex("/etc/ssh/sshd_config")
    if status != "ok" or text is None:
        cached = {"available": False, "values": {}, "source": None, "notes": notes, "error": status}
        ctx.cache["sshd"] = cached
        return cached
    values, file_notes = parse_sshd_config(text, ctx.host.read_text, ctx.host.glob)
    cached = {
        "available": True,
        "values": apply_defaults(values),
        "source": "file",
        "notes": notes + file_notes,
        "error": None,
    }
    ctx.cache["sshd"] = cached
    return cached


def auth_events(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("auth_events")
    if cached is not None:
        return cached
    window = _hours(ctx, "failed_login_window_hours", 24)
    errors: list[str] = []
    journal_events: list[dict[str, Any]] = []
    file_events: list[dict[str, Any]] = []
    if dig(ctx.config, "ssh_auth.use_journal", True) and ctx.host.which("journalctl"):
        since = (ctx.now - timedelta(hours=window)).strftime("%Y-%m-%d %H:%M:%S UTC")
        result = ctx.host.run(
            [
                "journalctl",
                "-t",
                "sshd",
                "-t",
                "ssh",
                "-t",
                "sudo",
                "--since",
                since,
                "-n",
                "8000",
                "--no-pager",
                "-o",
                "short-iso",
            ],
            timeout=40,
        )
        if result.stdout.strip():
            journal_events = parse_auth_text(result.stdout, ctx.now, window_hours=window)
        elif not result.missing and result.stderr.strip():
            errors.append(clip(result.stderr, 200))
    for path in dig(ctx.config, "ssh_auth.auth_log_paths", []) or []:
        status, text = ctx.host.read_text_ex(str(path), max_bytes=2_000_000)
        if status == "ok" and text:
            file_events.extend(parse_auth_text(text, ctx.now, window_hours=window))
        elif status == "denied":
            errors.append(f"denied: {path}")
    events = journal_events or file_events
    cached = {
        "events": events[:8000],
        "errors": errors,
        "available": bool(journal_events or file_events or not errors),
        "source": "journal" if journal_events else ("file" if file_events else None),
    }
    if not journal_events and not file_events:
        cached["available"] = False
    ctx.cache["auth_events"] = cached
    return cached


def listeners(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("listeners")
    if cached is not None:
        return cached
    if not ctx.host.which("ss"):
        cached = {"available": False, "listeners": [], "error": "ss not found"}
        ctx.cache["listeners"] = cached
        return cached
    result = ctx.host.run(["ss", "-H", "-tulnp"], timeout=20)
    text = result.stdout or ""
    if result.missing or (result.returncode != 0 and not text.strip()):
        result = ctx.host.run(["ss", "-tulnp"], timeout=20)
        text = result.stdout or ""
    if result.missing or (result.returncode != 0 and not text.strip()):
        cached = {"available": False, "listeners": [], "error": clip(result.stderr or "ss failed", 300)}
    else:
        cached = {"available": True, "listeners": parse_ss(text), "error": None}
    ctx.cache["listeners"] = cached
    return cached


def packages(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("packages")
    if cached is not None:
        return cached
    if not ctx.host.which("dpkg-query"):
        cached = {"available": False, "packages": {}, "error": "dpkg-query not found"}
    else:
        result = ctx.host.run(["dpkg-query", "-W", "-f", DPKG_FORMAT], timeout=60)
        if result.stdout.strip():
            cached = {"available": True, "packages": parse_dpkg_query(result.stdout), "error": None, "source": "dpkg-query"}
        else:
            cached = {"available": False, "packages": {}, "error": clip(result.stderr or "dpkg-query failed", 300)}
    ctx.cache["packages"] = cached
    return cached


def processes(ctx: Any) -> list[Any]:
    cached = ctx.cache.get("processes")
    if cached is None:
        cached = ctx.host.iter_processes()
        ctx.cache["processes"] = cached
    return cached


def kernel_modules(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("kernel_modules")
    if cached is not None:
        return cached
    names: list[str] = []
    source: Optional[str] = None
    text = ctx.host.read_text("/proc/modules")
    if text:
        source = "/proc/modules"
        for line in text.splitlines():
            parts = line.split()
            if parts:
                names.append(parts[0])
    elif ctx.host.which("lsmod"):
        result = ctx.host.run(["lsmod"], timeout=15)
        if result.stdout.strip():
            source = "lsmod"
            for line in result.stdout.splitlines():
                parts = line.split()
                if not parts or parts[0] == "Module":
                    continue
                names.append(parts[0])
    cached = {"available": source is not None, "modules": sorted(set(names)), "source": source}
    ctx.cache["kernel_modules"] = cached
    return cached


def accounts(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("accounts")
    if cached is not None:
        return cached
    passwd_status, passwd = ctx.host.read_text_ex("/etc/passwd")
    group_status, group = ctx.host.read_text_ex("/etc/group")
    hosts_status, hosts = ctx.host.read_text_ex("/etc/hosts")
    cached = {
        "passwd_status": passwd_status,
        "group_status": group_status,
        "hosts_status": hosts_status,
        "users": parse_passwd(passwd or "") if passwd_status == "ok" and passwd is not None else {},
        "groups": parse_group(group or "") if group_status == "ok" and group is not None else {},
        "hosts": hosts_entries(hosts or "") if hosts_status == "ok" and hosts is not None else [],
    }
    ctx.cache["accounts"] = cached
    return cached


def _command_text(ctx: Any, argv: list[str], timeout: int = 20) -> Optional[str]:
    if not ctx.host.which(argv[0]):
        return None
    result = ctx.host.run(argv, timeout=timeout)
    if result.missing or (result.returncode != 0 and not (result.stdout or "").strip()):
        return None
    return result.stdout


def firewall(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("firewall")
    if cached is not None:
        return cached
    ufw_text = _command_text(ctx, ["ufw", "status", "verbose"])
    nft_text = _command_text(ctx, ["nft", "list", "ruleset"], timeout=30)
    iptables_text = _command_text(ctx, ["iptables", "-S"])
    ip6_text = _command_text(ctx, ["ip6tables", "-S"])
    cached = {
        "ufw": parse_ufw(ufw_text),
        "nft": parse_nft(nft_text),
        "iptables": parse_iptables(iptables_text),
        "ip6tables": parse_iptables(ip6_text),
    }
    ctx.cache["firewall"] = cached
    return cached


def fail2ban(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("fail2ban")
    if cached is not None:
        return cached
    if not ctx.host.which("fail2ban-client"):
        cached = {"available": False, "jails": [], "error": "fail2ban-client not found"}
        ctx.cache["fail2ban"] = cached
        return cached
    result = ctx.host.run(["fail2ban-client", "status"], timeout=20)
    if result.returncode != 0 and not result.stdout.strip():
        cached = {"available": False, "jails": [], "error": clip(result.stderr or "fail2ban-client failed", 300)}
        ctx.cache["fail2ban"] = cached
        return cached
    names = parse_fail2ban_status(result.stdout)[:20]
    jails = []
    for name in names:
        detail = ctx.host.run(["fail2ban-client", "status", name], timeout=20)
        parsed = parse_fail2ban_jail(detail.stdout or "")
        parsed["name"] = name
        jails.append(parsed)
    cached = {"available": True, "jails": jails, "error": None}
    ctx.cache["fail2ban"] = cached
    return cached


def docker_state(ctx: Any) -> dict[str, Any]:
    cached = ctx.cache.get("docker")
    if cached is not None:
        return cached
    if dig(ctx.config, "docker.enabled", True) is False:
        cached = {"available": False, "containers": [], "reason": "docker checks disabled in config"}
        ctx.cache["docker"] = cached
        return cached
    if not ctx.host.which("docker"):
        cached = {"available": False, "containers": [], "reason": "docker not installed"}
        ctx.cache["docker"] = cached
        return cached
    listed = ctx.host.run(["docker", "ps", "-aq", "--no-trunc"], timeout=30)
    if listed.returncode != 0 and not listed.stdout.strip():
        cached = {
            "available": False,
            "containers": [],
            "reason": docker_unavailable_reason(listed.stderr, listed.returncode),
        }
        ctx.cache["docker"] = cached
        return cached
    ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
    containers: list[dict[str, Any]] = []
    for offset in range(0, len(ids), 50):
        batch = ids[offset : offset + 50]
        inspected = ctx.host.run(["docker", "inspect", *batch], timeout=60)
        if not inspected.stdout.strip():
            cached = {
                "available": False,
                "containers": containers,
                "reason": docker_unavailable_reason(inspected.stderr, inspected.returncode),
            }
            ctx.cache["docker"] = cached
            return cached
        try:
            raw = extract_json_array(inspected.stdout)
        except (ValueError, Exception) as exc:  # json.JSONDecodeError is a ValueError
            cached = {"available": False, "containers": containers, "reason": f"docker inspect JSON was invalid: {exc}"}
            ctx.cache["docker"] = cached
            return cached
        for item in raw:
            if isinstance(item, dict):
                containers.append(summarize_container(item))
    cached = {"available": True, "containers": containers, "reason": None}
    ctx.cache["docker"] = cached
    return cached
