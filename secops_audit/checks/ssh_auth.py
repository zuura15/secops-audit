"""SSH daemon hardening, authorized keys, login activity, and sudo."""

from __future__ import annotations

from typing import Any, Optional

from secops_audit.checks.base import CheckModule, by_id, prefer, result, skipped
from secops_audit.config import dig, threshold
from secops_audit.facts import accounts, auth_events, sshd_config
from secops_audit.indicators import SUSPICIOUS_COMMANDS, compile_patterns, match_text, worst_match
from secops_audit.models import CheckSpec
from secops_audit.parsers.accounts import (
    expand_authorized_keys_path,
    login_users,
    parse_authorized_keys,
    parse_sudoers,
)
from secops_audit.parsers.authlog import is_loopback
from secops_audit.parsers.sshd import protocol_is_unsafe
from secops_audit.state import diff_maps, section_items
from secops_audit.util import clip, isoformat

MODULE = "ssh_auth"

SPECS = [
    CheckSpec("ssh.permit_root_login", MODULE, "PermitRootLogin is not yes, and preferably no.", min_profile="quick"),
    CheckSpec("ssh.password_authentication", MODULE, "Password authentication is disabled.", min_profile="quick"),
    CheckSpec("ssh.pubkey_authentication", MODULE, "Public-key authentication is enabled.", min_profile="quick"),
    CheckSpec("ssh.permit_empty_passwords", MODULE, "Empty passwords are rejected.", min_profile="quick"),
    CheckSpec("ssh.max_auth_tries", MODULE, "MaxAuthTries is at or below the configured limit.", min_profile="quick"),
    CheckSpec("ssh.x11_forwarding", MODULE, "X11 forwarding setting.", min_profile="quick"),
    CheckSpec("ssh.keyboard_interactive", MODULE, "Keyboard-interactive authentication does not bypass a disabled password policy.", min_profile="quick"),
    CheckSpec("ssh.protocol", MODULE, "SSH protocol 1 is not enabled.", min_profile="quick"),
    CheckSpec("ssh.failed_logins", MODULE, "Failed SSH logins in the window are under the threshold.", root_recommended=True, min_profile="quick"),
    CheckSpec("ssh.authorized_keys", MODULE, "authorized_keys inventory, permissions, and drift.", min_profile="quick"),
    CheckSpec("ssh.config_permissions", MODULE, "sshd_config is not group or world writable.", min_profile="standard"),
    CheckSpec("ssh.allow_tcp_forwarding", MODULE, "TCP forwarding setting.", min_profile="standard"),
    CheckSpec("ssh.successful_logins", MODULE, "Recent successful SSH logins.", root_recommended=True, min_profile="standard"),
    CheckSpec("ssh.root_logins", MODULE, "Successful root SSH logins from non-loopback addresses.", root_recommended=True, min_profile="standard"),
    CheckSpec("ssh.sudoers", MODULE, "sudoers permissions and NOPASSWD: ALL rules.", root_recommended=True, min_profile="standard"),
    CheckSpec("ssh.sudo_activity", MODULE, "Recent sudo commands.", root_recommended=True, min_profile="standard"),
]

_CONFIG_IDS = {
    "ssh.permit_root_login",
    "ssh.password_authentication",
    "ssh.pubkey_authentication",
    "ssh.permit_empty_passwords",
    "ssh.max_auth_tries",
    "ssh.x11_forwarding",
    "ssh.keyboard_interactive",
    "ssh.protocol",
    "ssh.allow_tcp_forwarding",
}


def _yes(value: str) -> bool:
    return str(value).strip().lower() in {"yes", "true"}


def _no(value: str) -> bool:
    return str(value).strip().lower() in {"no", "false"}


def _int_value(value: str) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


class SshAuthModule(CheckModule):
    name = MODULE
    description = "SSHD hardening, authorized_keys drift, login activity, and sudo."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        findings: list[Any] = []
        loaded = sshd_config(ctx)
        if not loaded["available"]:
            reason = "OpenSSH server configuration could not be read."
            if loaded.get("error") == "denied":
                reason = "OpenSSH configuration is not readable by this user."
            for spec in active.values():
                if spec.id in _CONFIG_IDS:
                    findings.append(skipped(spec, reason, "Run with permission to read sshd_config, or run sshd -T."))
        else:
            findings.extend(_config_findings(active, loaded, ctx))
        if "ssh.config_permissions" in active:
            findings.append(_config_permissions(active["ssh.config_permissions"], ctx))
        if "ssh.authorized_keys" in active:
            findings.append(_authorized_keys(active["ssh.authorized_keys"], ctx, loaded))
        if any(key in active for key in ("ssh.failed_logins", "ssh.successful_logins", "ssh.root_logins", "ssh.sudo_activity")):
            findings.extend(_login_findings(active, ctx))
        if "ssh.sudoers" in active:
            findings.append(_sudoers(active["ssh.sudoers"], ctx))
        return findings


def _config_findings(active: dict[str, CheckSpec], loaded: dict[str, Any], ctx: Any) -> list[Any]:
    values = loaded["values"]
    source = loaded["source"]
    notes = loaded.get("notes") or []
    out: list[Any] = []

    def emit(check_id: str, status: str, severity: str, summary: str, remediation: str, extra: Optional[dict[str, Any]] = None) -> None:
        spec = active.get(check_id)
        if spec is None:
            return
        details = {"source": source, "value": values.get(check_id.split(".", 1)[-1], values.get(_VALUE_KEYS.get(check_id, ""), ""))}
        details["assessed"] = {key: values.get(key) for key in _ASSESSED if key in values}
        if notes:
            details["notes"] = notes[:10]
        if extra:
            details.update(extra)
        out.append(result(spec, status, severity, summary, details, remediation))

    root_value = str(values.get("permitrootlogin", "prohibit-password"))
    root_norm = root_value.lower()
    if root_norm in {"yes", "true"}:
        emit("ssh.permit_root_login", "fail", "high", "Root SSH login is enabled for any authentication method.", "Set PermitRootLogin no and reload sshd.", {"value": root_value})
    elif root_norm in {"prohibit-password", "without-password"}:
        emit("ssh.permit_root_login", "warn", "medium", "Root SSH login is allowed with public-key authentication.", "Set PermitRootLogin no unless this host is a deliberate break-glass path.", {"value": root_value})
    elif root_norm == "forced-commands-only":
        emit("ssh.permit_root_login", "info", "low", "Root SSH login is limited to forced commands.", "", {"value": root_value})
    elif _no(root_value):
        emit("ssh.permit_root_login", "pass", "info", "Root SSH login is disabled.", "", {"value": root_value})
    else:
        emit("ssh.permit_root_login", "warn", "medium", f"Unrecognized PermitRootLogin value {root_value!r}.", "Set PermitRootLogin no.", {"value": root_value})

    password = str(values.get("passwordauthentication", "yes"))
    if _yes(password):
        emit("ssh.password_authentication", "warn", "medium", "SSH password authentication is enabled.", "Set PasswordAuthentication no after confirming key access, then reload sshd.", {"value": password})
    else:
        emit("ssh.password_authentication", "pass", "info", "SSH password authentication is disabled.", "", {"value": password})

    pubkey = str(values.get("pubkeyauthentication", "yes"))
    if _no(pubkey):
        emit("ssh.pubkey_authentication", "fail", "high", "SSH public-key authentication is disabled.", "Set PubkeyAuthentication yes.", {"value": pubkey})
    else:
        emit("ssh.pubkey_authentication", "pass", "info", "SSH public-key authentication is enabled.", "", {"value": pubkey})

    empty = str(values.get("permitemptypasswords", "no"))
    if _yes(empty):
        emit("ssh.permit_empty_passwords", "fail", "critical", "SSH permits empty passwords.", "Set PermitEmptyPasswords no and reload sshd.", {"value": empty})
    else:
        emit("ssh.permit_empty_passwords", "pass", "info", "SSH rejects empty passwords.", "", {"value": empty})

    limit = int(threshold(ctx.config, "max_auth_tries", 4) or 4)
    raw_tries = str(values.get("maxauthtries", "6"))
    tries = _int_value(raw_tries)
    if tries is None:
        emit("ssh.max_auth_tries", "warn", "low", f"MaxAuthTries value {raw_tries!r} is not an integer.", "Set MaxAuthTries to a small integer.", {"value": raw_tries, "limit": limit})
    elif tries > max(limit * 2, limit + 6):
        emit("ssh.max_auth_tries", "fail", "high", f"MaxAuthTries is {tries}, above the limit of {limit}.", "Lower MaxAuthTries and reload sshd.", {"value": raw_tries, "limit": limit})
    elif tries > limit:
        emit("ssh.max_auth_tries", "warn", "medium", f"MaxAuthTries is {tries}, above the limit of {limit}.", "Lower MaxAuthTries and reload sshd.", {"value": raw_tries, "limit": limit})
    else:
        emit("ssh.max_auth_tries", "pass", "info", f"MaxAuthTries is {tries}.", "", {"value": raw_tries, "limit": limit})

    x11 = str(values.get("x11forwarding", "no"))
    if _yes(x11):
        emit("ssh.x11_forwarding", "info", "low", "X11 forwarding is enabled.", "Set X11Forwarding no on hosts that do not need remote X11.", {"value": x11})
    else:
        emit("ssh.x11_forwarding", "pass", "info", "X11 forwarding is disabled.", "", {"value": x11})

    kbd = str(values.get("kbdinteractiveauthentication", values.get("challengeresponseauthentication", "no")))
    challenge = str(values.get("challengeresponseauthentication", kbd))
    if (_yes(kbd) or _yes(challenge)) and _no(password):
        emit(
            "ssh.keyboard_interactive",
            "warn",
            "medium",
            "Keyboard-interactive authentication is enabled while password authentication is disabled.",
            "Set KbdInteractiveAuthentication no so it cannot bypass PasswordAuthentication no.",
            {"kbd": kbd, "challenge": challenge, "password": password},
        )
    elif _yes(kbd) or _yes(challenge):
        emit("ssh.keyboard_interactive", "info", "low", "Keyboard-interactive authentication is enabled.", "Disable it when password logins are not required.", {"kbd": kbd, "challenge": challenge})
    else:
        emit("ssh.keyboard_interactive", "pass", "info", "Keyboard-interactive authentication is disabled.", "", {"kbd": kbd, "challenge": challenge})

    protocol = values.get("protocol")
    if protocol and protocol_is_unsafe(str(protocol)):
        emit("ssh.protocol", "fail", "critical", f"SSH protocol includes version 1 ({protocol}).", "Remove protocol 1. Modern OpenSSH only supports protocol 2.", {"value": protocol})
    else:
        emit("ssh.protocol", "pass", "info", "SSH protocol 1 is not enabled.", "", {"value": protocol})

    tcp = str(values.get("allowtcpforwarding", "yes"))
    if _yes(tcp) or tcp.lower() in {"all", "yes"}:
        emit("ssh.allow_tcp_forwarding", "info", "low", "TCP forwarding is enabled.", "Set AllowTcpForwarding no on hosts that should not tunnel traffic.", {"value": tcp})
    else:
        emit("ssh.allow_tcp_forwarding", "pass", "info", "TCP forwarding is restricted.", "", {"value": tcp})
    return out


_ASSESSED = (
    "permitrootlogin",
    "passwordauthentication",
    "pubkeyauthentication",
    "permitemptypasswords",
    "maxauthtries",
    "x11forwarding",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "allowtcpforwarding",
    "protocol",
)
_VALUE_KEYS = {spec_id: spec_id.split(".", 1)[-1] for spec_id in _CONFIG_IDS}


def _config_permissions(spec: CheckSpec, ctx: Any) -> Any:
    st = ctx.host.file_stat("/etc/ssh/sshd_config")
    if st is None:
        return result(spec, "info", "low", "sshd_config was not found at /etc/ssh/sshd_config.", {"path": "/etc/ssh/sshd_config"})
    details = {"path": "/etc/ssh/sshd_config", "mode": st.mode_octal, "uid": st.uid, "symlink": st.is_symlink}
    if st.is_symlink:
        return result(spec, "fail", "high", "sshd_config is a symlink.", details, "Replace the symlink with a root-owned regular file.")
    if st.is_world_writable:
        return result(spec, "fail", "critical", "sshd_config is world-writable.", details, "Restore mode 0644 and root ownership.")
    if st.mode & 0o020:
        return result(spec, "warn", "medium", "sshd_config is group-writable.", details, "Restore mode 0644.")
    if st.uid != 0:
        return result(spec, "warn", "medium", "sshd_config is not owned by uid 0.", details, "Change the owner to root.")
    return result(spec, "pass", "info", "sshd_config permissions are restrictive.", details)


def _authorized_keys(spec: CheckSpec, ctx: Any, loaded: dict[str, Any]) -> Any:
    info = accounts(ctx)
    if info["passwd_status"] != "ok":
        return skipped(spec, "Could not read /etc/passwd to locate authorized_keys files.")
    patterns = ".ssh/authorized_keys .ssh/authorized_keys2"
    if loaded.get("available"):
        patterns = str(loaded["values"].get("authorizedkeysfile") or patterns)
    limit = int(dig(ctx.config, "ssh_auth.authorized_keys_limit", 500) or 500)
    inventory: list[dict[str, Any]] = []
    fingerprints: dict[str, list[str]] = {}
    status, severity = "pass", "info"
    notes: list[str] = []
    remediation = ""
    for user, record in login_users(info["users"])[:limit]:
        home = record.get("home") or ""
        if not home or home == "/nonexistent":
            continue
        for pattern in patterns.split():
            path = expand_authorized_keys_path(pattern, user, home)
            if not ctx.host.exists(path):
                continue
            file_stat = ctx.host.file_stat(path)
            parent = ctx.host.file_stat(path.rsplit("/", 1)[0] or "/")
            text_status, text = ctx.host.read_text_ex(path)
            entry: dict[str, Any] = {"user": user, "path": path}
            if file_stat is not None:
                entry["mode"] = file_stat.mode_octal
                if file_stat.is_symlink or file_stat.is_world_writable or (parent and parent.is_world_writable):
                    status, severity = prefer(status, severity, "fail", "high")
                    notes.append(f"{path} or its directory is a symlink or world-writable")
                    remediation = "Set ~/.ssh to mode 0700 and authorized_keys to mode 0600, owned by the user."
            if text_status == "denied":
                entry["error"] = "denied"
                notes.append(f"unreadable: {path}")
                inventory.append(entry)
                continue
            keys = parse_authorized_keys(text or "")
            kept = []
            user_fps = []
            for key in keys:
                if key.get("error"):
                    status, severity = prefer(status, severity, "warn", "low")
                    notes.append(f"unparsed key in {path}")
                if key.get("fingerprint"):
                    user_fps.append(key["fingerprint"])
                kept.append({k: key[k] for k in ("type", "fingerprint", "comment", "options", "error")})
            entry["keys"] = kept
            fingerprints[user] = sorted(set(user_fps))
            inventory.append(entry)
    items = {user: fps for user, fps in fingerprints.items()}
    details: dict[str, Any] = {"keys": inventory[:100], "notes": notes[:20]}
    summary = f"Found {sum(len(v) for v in items.values())} authorized key(s) for {len(inventory)} file(s)."
    if ctx.state is None:
        if status == "pass":
            status, severity = "info", "info"
        summary += " Drift detection is off until --state-dir is set."
    else:
        previous = section_items(ctx.state.section("authorized_keys"))
        ctx.state.put("authorized_keys", items)
        if previous is None:
            details["baseline"] = "initialized"
            if status == "pass":
                status, severity = "info", "info"
                summary = "Authorized-keys baseline initialized. " + summary
        else:
            diff = diff_maps(previous, items)
            details["diff"] = diff
            if diff["added"]:
                status, severity = prefer(status, severity, "warn", "medium")
                summary = f"New authorized keys for {', '.join(diff['added'][:8])}."
                remediation = remediation or "Confirm each new key with the account owner and remove any that were not approved."
            elif diff["removed"] or diff["changed"]:
                if status == "pass":
                    status, severity = "info", "low"
                summary = "Authorized keys changed since the baseline. " + summary
            elif status == "pass":
                summary = "No authorized-key drift. " + summary
    return result(spec, status, severity, summary, details, remediation)


def _login_findings(active: dict[str, CheckSpec], ctx: Any) -> list[Any]:
    loaded = auth_events(ctx)
    out: list[Any] = []
    if not loaded["available"]:
        reason = "SSH auth logs were not readable."
        if loaded["errors"]:
            reason = "SSH auth logs were not readable: " + "; ".join(loaded["errors"][:3])
        remediation = "Add this user to the systemd-journal group or run the audit with permission to read auth logs."
        for check_id in ("ssh.failed_logins", "ssh.successful_logins", "ssh.root_logins", "ssh.sudo_activity"):
            if check_id in active:
                out.append(skipped(active[check_id], reason, remediation))
        return out
    events = loaded["events"]
    failed = [event for event in events if event.get("kind") == "failed"]
    accepted = [event for event in events if event.get("kind") == "accepted"]
    sudo = [event for event in events if event.get("kind") == "sudo"]
    limit = int(threshold(ctx.config, "failed_logins", 20) or 20)
    if "ssh.failed_logins" in active:
        out.append(_failed(active["ssh.failed_logins"], failed, limit))
    if "ssh.successful_logins" in active:
        out.append(_accepted(active["ssh.successful_logins"], accepted))
    if "ssh.root_logins" in active:
        out.append(_root_logins(active["ssh.root_logins"], accepted))
    if "ssh.sudo_activity" in active:
        out.append(_sudo_activity(active["ssh.sudo_activity"], sudo, ctx))
    return out


def _public_event(event: dict[str, Any]) -> dict[str, Any]:
    moment = event.get("ts")
    return {
        "user": event.get("user"),
        "ip": event.get("ip"),
        "method": event.get("method"),
        "key": event.get("key") or "",
        "command": clip(event.get("command") or "", 160),
        "ts": isoformat(moment) if hasattr(moment, "tzinfo") and moment is not None else None,
    }


def _failed(spec: CheckSpec, events: list[dict[str, Any]], limit: int) -> Any:
    by_ip: dict[str, int] = {}
    by_user: dict[str, int] = {}
    for event in events:
        ip = str(event.get("ip") or "")
        user = str(event.get("user") or "")
        by_ip[ip] = by_ip.get(ip, 0) + 1
        by_user[user] = by_user.get(user, 0) + 1
    total = len(events)
    details = {
        "total": total,
        "threshold": limit,
        "top_ips": sorted(({"ip": ip, "count": count} for ip, count in by_ip.items()), key=lambda item: (-item["count"], item["ip"]))[:10],
        "top_users": sorted(({"user": user, "count": count} for user, count in by_user.items()), key=lambda item: (-item["count"], item["user"]))[:10],
    }
    if total >= limit * 5:
        return result(spec, "fail", "high", f"{total} failed SSH logins in the window (threshold {limit}).", details, "Investigate the source addresses and confirm fail2ban or an equivalent control is banning them.")
    if total >= limit:
        return result(spec, "warn", "medium", f"{total} failed SSH logins in the window (threshold {limit}).", details, "Investigate the source addresses. Raise the threshold in config only after confirming the noise is expected.")
    return result(spec, "pass", "info", f"{total} failed SSH logins in the window.", details)


def _accepted(spec: CheckSpec, events: list[dict[str, Any]]) -> Any:
    rows = [_public_event(event) for event in events[:50]]
    if not rows:
        return result(spec, "pass", "info", "No successful SSH logins in the window.", {"logins": []})
    return result(spec, "info", "info", f"{len(events)} successful SSH login(s) in the window.", {"logins": rows, "total": len(events)})


def _root_logins(spec: CheckSpec, events: list[dict[str, Any]]) -> Any:
    remote = []
    worst = ("pass", "info")
    for event in events:
        if event.get("user") != "root":
            continue
        ip = str(event.get("ip") or "")
        if is_loopback(ip):
            continue
        remote.append(_public_event(event))
        method = str(event.get("method") or "").lower()
        if method in {"password", "keyboard-interactive"}:
            worst = prefer(worst[0], worst[1], "fail", "high")
        else:
            worst = prefer(worst[0], worst[1], "warn", "medium")
    if not remote:
        return result(spec, "pass", "info", "No remote root SSH logins in the window.", {"logins": []})
    remediation = "Disable PermitRootLogin and use a personal account with sudo."
    summary = f"{len(remote)} remote root SSH login(s) in the window."
    return result(spec, worst[0], worst[1], summary, {"logins": remote[:30]}, remediation)


def _sudo_activity(spec: CheckSpec, events: list[dict[str, Any]], ctx: Any) -> Any:
    compiled, errors = compile_patterns(SUSPICIOUS_COMMANDS)
    hits = []
    rows = []
    for event in events[:50]:
        command = str(event.get("command") or "")
        rows.append(_public_event(event))
        matched = match_text(command, compiled)
        if matched:
            hits.append({"command": clip(command, 160), "user": event.get("user"), "matches": matched})
    details = {"commands": rows, "suspicious": hits[:20], "pattern_errors": errors}
    if hits:
        severity = worst_match([item for hit in hits for item in hit["matches"]]) or "high"
        status = "fail" if severity in {"high", "critical"} else "warn"
        return result(spec, status, severity, f"{len(hits)} suspicious sudo command(s) in the window.", details, "Review the commands and remove any persistence they created.")
    if not rows:
        return result(spec, "pass", "info", "No sudo commands in the window.", details)
    return result(spec, "info", "info", f"{len(events)} sudo command(s) in the window.", details)


def _sudoers(spec: CheckSpec, ctx: Any) -> Any:
    status_text, text = ctx.host.read_text_ex("/etc/sudoers")
    if status_text == "denied":
        return skipped(spec, "sudoers is not readable by this user.", "Re-run with root if you want the sudoers policy check.")
    if status_text != "ok" or text is None:
        return result(spec, "warn", "medium", "/etc/sudoers is missing.", {"path": "/etc/sudoers"}, "Restore the distribution sudoers file.")
    st = ctx.host.file_stat("/etc/sudoers")
    rules = parse_sudoers(text)
    risky = [rule["raw"] for rule in rules if rule["risk"] != "none"]
    critical = [rule["raw"] for rule in rules if rule["risk"] == "critical"]
    included = []
    for rule in rules:
        if rule["kind"] != "include":
            continue
        raw = rule["raw"]
        parts = raw.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in {"@includedir", "#includedir"}:
            directory = parts[1]
            names = ctx.host.list_dir(directory) or []
            for name in names:
                path = directory.rstrip("/") + "/" + name
                status_inc, snippet = ctx.host.read_text_ex(path)
                if status_inc != "ok" or snippet is None:
                    continue
                for extra in parse_sudoers(snippet):
                    if extra["risk"] == "critical":
                        critical.append(f"{path}: {extra['raw']}")
                    elif extra["risk"] == "medium":
                        risky.append(f"{path}: {extra['raw']}")
                included.append(path)
    details: dict[str, Any] = {"risky": risky[:30], "included": included[:30]}
    if st is not None:
        details["mode"] = st.mode_octal
        details["uid"] = st.uid
        if st.is_world_writable or st.is_symlink:
            return result(spec, "fail", "critical", "sudoers is world-writable or a symlink.", details, "Restore root ownership and mode 0440.")
    if critical:
        return result(spec, "fail", "critical", "sudoers grants NOPASSWD: ALL to every user.", details, "Remove the ALL NOPASSWD rule and name the specific accounts and commands.")
    if risky:
        return result(spec, "warn", "medium", "sudoers contains NOPASSWD: ALL.", details, "Replace NOPASSWD: ALL with an explicit command list.")
    return result(spec, "pass", "info", "No unrestricted NOPASSWD: ALL sudoers rules were found.", details)
