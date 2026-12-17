"""Shared fixtures for in-memory audits."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any

from secops_audit.config import DEFAULT_CONFIG, deep_merge
from secops_audit.host import CommandResult, MemoryHost, Process
from secops_audit.runner import run_audit

NOW = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)


def config(**overrides: Any) -> dict[str, Any]:
    return deep_merge(DEFAULT_CONFIG, overrides)


def finding(report: dict[str, Any], check_id: str) -> dict[str, Any]:
    matches = [item for item in report["checks"] if item["id"] == check_id]
    if len(matches) != 1:
        ids = [item["id"] for item in report["checks"]]
        raise AssertionError(f"{check_id} not unique in {ids}")
    return matches[0]


def audit(host: MemoryHost, cfg: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("now", NOW)
    return run_audit(host, cfg, **kwargs)


def passwd(*rows: str) -> str:
    body = [
        "root:x:0:0:root:/root:/bin/bash",
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    ]
    body.extend(rows)
    return "\n".join(body) + "\n"


def group(*rows: str) -> str:
    body = [
        "root:x:0:",
        "sudo:x:27:root",
        "docker:x:999:",
    ]
    body.extend(rows)
    return "\n".join(body) + "\n"


def hosts(extra: str = "") -> str:
    text = "127.0.0.1 localhost\n::1 localhost\n"
    if extra:
        text += extra
        if not extra.endswith("\n"):
            text += "\n"
    return text


def secure_sshd() -> str:
    return "\n".join(
        [
            "PermitRootLogin no",
            "PasswordAuthentication no",
            "PubkeyAuthentication yes",
            "PermitEmptyPasswords no",
            "MaxAuthTries 3",
            "X11Forwarding no",
            "KbdInteractiveAuthentication no",
            "ChallengeResponseAuthentication no",
            "AllowTcpForwarding no",
            "AuthorizedKeysFile .ssh/authorized_keys",
            "",
        ]
    )


def ed25519_line(comment: str = "laptop") -> str:
    blob = base64.b64encode(b"example-ed25519-key-" + comment.encode()).decode()
    return f"ssh-ed25519 {blob} {comment}\n"


def base_host() -> MemoryHost:
    host = MemoryHost()
    host.add_file("/etc/passwd", passwd())
    host.add_file("/etc/group", group())
    host.add_file("/etc/hosts", hosts())
    host.add_file("/etc/ssh/sshd_config", secure_sshd(), mode=0o644)
    host.add_dir("/root/.ssh", mode=0o700)
    host.add_file("/root/.ssh/authorized_keys", ed25519_line(), mode=0o600)
    host.add_file("/proc/modules", "nf_tables 100 0 - Live 0x1\n")
    host.add_file("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n", mode=0o440)
    return host


def ss_line(address: str, port: int, process: str = "sshd", pid: int = 1) -> str:
    return f'tcp LISTEN 0 128 {address}:{port} 0.0.0.0:* users:(("{process}",pid={pid},fd=3))'


def command_ok(stdout: str) -> CommandResult:
    return CommandResult(returncode=0, stdout=stdout)


def miner() -> Process:
    return Process(pid=42, uid=0, exe="/tmp/xmrig", cmdline="/tmp/xmrig --url stratum+tcp://pool.example", comm="xmrig")
