"""Day-over-day baselines stored only under an explicit state directory."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from secops_audit import SCHEMA_VERSION
from secops_audit.errors import UsageError
from secops_audit.util import isoformat, safe_hostname, utcnow

# Exact paths only. A dedicated subdirectory the operator names is allowed.
# The tool never chooses one of these on its own.
_EXACT_FORBIDDEN = {
    "/",
    "/tmp",
    "/var/tmp",
    "/dev",
    "/dev/shm",
    "/proc",
    "/sys",
    "/run",
    "/var/run",
}


def validate_state_dir(directory: str) -> Path:
    if not directory or not str(directory).strip():
        raise UsageError("state directory is empty")
    if "\x00" in directory:
        raise UsageError("state directory path is invalid")
    path = Path(directory).expanduser().resolve()
    if str(path) in _EXACT_FORBIDDEN:
        raise UsageError(
            f"refusing to use {path} as a state directory; pass a dedicated directory"
        )
    return path


def diff_maps(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Compare two JSON objects keyed by identity. Order of keys does not matter."""
    old_keys = set(old)
    new_keys = set(new)
    added = sorted(new_keys - old_keys)
    removed = sorted(old_keys - new_keys)
    changed = sorted(key for key in (old_keys & new_keys) if old[key] != new[key])
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": len(old_keys & new_keys) - len(changed),
    }


def section_items(section: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not section:
        return None
    items = section.get("items")
    if isinstance(items, dict):
        return items
    return None


class StateStore:
    """JSON baseline for one host. Writes are atomic and private to this directory."""

    def __init__(self, directory: str, hostname: str) -> None:
        self.root = validate_state_dir(directory)
        self.hostname = hostname
        self.host_dir = self.root / safe_hostname(hostname)
        self.path = self.host_dir / "baseline.json"
        self.dirty = False
        self.loaded_existing = False
        self.data: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "hostname": hostname,
            "sections": {},
        }
        if self.path.is_file():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise UsageError(f"baseline {self.path} could not be read: {exc}") from exc
            if not isinstance(loaded, dict) or not isinstance(loaded.get("sections"), dict):
                raise UsageError(f"baseline {self.path} is not a secops-audit state file")
            self.data = loaded
            self.loaded_existing = True

    def section(self, name: str) -> Optional[dict[str, Any]]:
        sections = self.data.get("sections") or {}
        value = sections.get(name)
        if isinstance(value, dict):
            return value
        return None

    def put(self, name: str, items: dict[str, Any], *, initialized_at: Optional[str] = None) -> None:
        previous = self.section(name)
        stamp = initialized_at
        if previous and previous.get("initialized_at"):
            stamp = str(previous["initialized_at"])
        elif not stamp:
            stamp = isoformat(utcnow())
        self.data.setdefault("sections", {})[name] = {
            "initialized_at": stamp,
            "items": items,
        }
        self.dirty = True

    def save(self) -> None:
        if not self.dirty:
            return
        self.data["schema_version"] = SCHEMA_VERSION
        self.data["hostname"] = self.hostname
        self.data["updated"] = isoformat(utcnow())
        self.host_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(self.host_dir, 0o700)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            # The parent may be a home directory we do not own the mode of.
            pass
        temporary = self.path.with_suffix(".json.tmp")
        payload = json.dumps(self.data, indent=2, sort_keys=True) + "\n"
        temporary.write_text(payload, encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.path)
        os.chmod(self.path, 0o600)
        self.dirty = False
