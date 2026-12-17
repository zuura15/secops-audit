"""Defaults, JSON/TOML loading, and CLI overrides."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Optional

from secops_audit.errors import UsageError
from secops_audit.models import PROFILES
from secops_audit.tomlutil import TomlError, loads as loads_toml

DEFAULT_CONFIG: dict[str, Any] = {
    "profile": "standard",
    "format": "text",
    "state_dir": None,
    "threat_intel": None,
    "thresholds": {
        "failed_logins": 20,
        "failed_login_window_hours": 24,
        "disk_used_pct_warn": 90,
        "disk_used_pct_fail": 97,
        "inode_used_pct_warn": 90,
        "inode_used_pct_fail": 97,
        "memory_used_pct_warn": 90,
        "memory_used_pct_fail": 97,
        "max_auth_tries": 4,
        "log_window_hours": 24,
        "log_max_bytes": 20_000_000,
        "error_4xx_pct": 50,
        "error_5xx_pct": 5,
        "min_requests": 40,
        "probe_high_count": 50,
        "tls_min_days": 14,
        "tls_crit_days": 3,
    },
    "ssh_auth": {
        "auth_log_paths": ["/var/log/auth.log", "/var/log/secure"],
        "use_journal": True,
        "authorized_keys_limit": 500,
    },
    "persistence": {
        "cron_paths": [
            "/etc/crontab",
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
        ],
        "systemd_path": "/etc/systemd/system",
        "user_crontab_dir": "/var/spool/cron/crontabs",
        "max_files": 2000,
    },
    "intrusion": {
        "tmp_paths": ["/tmp", "/var/tmp", "/dev/shm"],
        "max_tmp_files": 5000,
        "run_debsums": False,
        "extra_process_patterns": [],
        "ignore_process_patterns": [],
        "login_accounting_paths": [
            "/var/run/utmp",
            "/run/utmp",
            "/var/log/wtmp",
            "/var/log/btmp",
            "/var/log/lastlog",
        ],
    },
    "network_firewall": {
        "expected_public_ports": [],
        "flag_unlisted_public": False,
        "unexpected_ports": [23, 2323, 3389, 5900],
        "reverse_tunnels": [],
    },
    "docker": {"enabled": True},
    "web_logs": {
        "window_hours": None,
        "sources": [],
        "extra_probe_regexes": [],
        "ignore_probe_ids": [],
        "min_probe_count": 1,
    },
    "origin_exposure": {
        "timeout": 5,
        "origins": [],
        "tls_hosts": [],
        "port_probes": [],
    },
    "system_hygiene": {
        "disk_paths": ["/"],
        "suid_paths": [
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
        ],
        "suid_max_files": 4000,
    },
    "github_repos": {
        "owners": [],
        "scan_authenticated_user": False,
        "lookback_hours": 48,
        "max_repos": 100,
        "max_commits_per_repo": 30,
        "extra_patterns": [],
        "ignore_repos": [],
        "api_url": "https://api.github.com",
        "timeout": 20,
    },
    "modules": {},
    "targets": [],
}


def dig(config: dict[str, Any], path: str, default: Any = None) -> Any:
    current: Any = config
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return default
        current = current[part]
    return current


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def load_config_text(text: str, suffix: str) -> dict[str, Any]:
    kind = suffix.lower()
    stripped = text.lstrip()
    try:
        if kind == ".json" or (kind not in {".toml"} and stripped[:1] in "{["):
            loaded = json.loads(text)
        else:
            loaded = loads_toml(text)
    except json.JSONDecodeError as exc:
        raise UsageError(f"config JSON is invalid: {exc}") from exc
    except TomlError as exc:
        raise UsageError(str(exc)) from exc
    except Exception as exc:
        raise UsageError(f"config could not be parsed: {exc}") from exc
    if not isinstance(loaded, dict):
        raise UsageError("config file must be a JSON object or TOML table")
    return loaded


def load_config_file(path: str) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.is_file():
        raise UsageError(f"config file not found: {path}")
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise UsageError(f"config file could not be read: {exc}") from exc
    return load_config_text(text, file_path.suffix)


def load_inventory(path: str) -> list[dict[str, Any]]:
    file_path = Path(path)
    if not file_path.is_file():
        raise UsageError(f"inventory file not found: {path}")
    try:
        loaded = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise UsageError(f"inventory JSON is invalid: {exc}") from exc
    except OSError as exc:
        raise UsageError(f"inventory file could not be read: {exc}") from exc
    if isinstance(loaded, dict) and "hosts" in loaded:
        loaded = loaded["hosts"]
    if not isinstance(loaded, list):
        raise UsageError("inventory must be a list or an object with a hosts list")
    hosts: list[dict[str, Any]] = []
    for index, item in enumerate(loaded):
        hosts.append(normalize_target(item, source=f"inventory[{index}]"))
    return hosts


def normalize_target(item: Any, source: str = "target") -> dict[str, Any]:
    if isinstance(item, str):
        data: dict[str, Any] = {"target": item}
    elif isinstance(item, dict):
        data = dict(item)
    else:
        raise UsageError(f"{source} must be a string or object")
    target = str(data.get("target") or "").strip()
    if not target or any(char.isspace() for char in target):
        raise UsageError(f"{source} has an empty or invalid SSH target")
    profile = data.get("profile")
    if profile is not None and profile not in PROFILES:
        raise UsageError(f"{source} profile must be one of {', '.join(PROFILES)}")
    port = data.get("port", data.get("ssh_port", 22))
    try:
        port_num = int(port)
    except (TypeError, ValueError) as exc:
        raise UsageError(f"{source} SSH port is not an integer") from exc
    if not 1 <= port_num <= 65535:
        raise UsageError(f"{source} SSH port is out of range")
    return {
        "name": str(data.get("name") or target),
        "target": target,
        "port": port_num,
        "key": data.get("key") or data.get("ssh_key"),
        "jump": data.get("jump") or data.get("ssh_jump"),
        "sudo": bool(data.get("sudo", False)),
        "profile": profile,
    }


def targets_from_config(config: dict[str, Any]) -> list[dict[str, Any]]:
    raw = config.get("targets") or []
    if not isinstance(raw, list):
        raise UsageError("config targets must be a list")
    return [normalize_target(item, source=f"targets[{index}]") for index, item in enumerate(raw)]


def resolve_config(
    *,
    config_path: Optional[str] = None,
    embedded: Optional[dict[str, Any]] = None,
    profile: Optional[str] = None,
    output_format: Optional[str] = None,
    state_dir: Optional[str] = None,
    threat_intel: Optional[str] = None,
) -> dict[str, Any]:
    file_cfg: dict[str, Any] = {}
    if config_path:
        file_cfg = load_config_file(config_path)
    elif embedded is not None:
        if not isinstance(embedded, dict):
            raise UsageError("embedded config must be an object")
        file_cfg = embedded
    merged = deep_merge(DEFAULT_CONFIG, file_cfg)
    if profile:
        if profile not in PROFILES:
            raise UsageError(f"profile must be one of {', '.join(PROFILES)}")
        merged["profile"] = profile
    elif merged.get("profile") not in PROFILES:
        raise UsageError(f"profile must be one of {', '.join(PROFILES)}")
    if output_format:
        if output_format not in ("json", "markdown", "text"):
            raise UsageError("format must be json, markdown, or text")
        merged["format"] = output_format
    elif merged.get("format") not in ("json", "markdown", "text"):
        raise UsageError("format must be json, markdown, or text")
    if state_dir is not None:
        merged["state_dir"] = state_dir
    if threat_intel is not None:
        merged["threat_intel"] = threat_intel
    return merged


def threshold(config: dict[str, Any], name: str, default: Any = None) -> Any:
    return dig(config, f"thresholds.{name}", default)
