"""OpenSSH server configuration parsers.

``sshd -T`` is preferred because it prints the effective configuration.
The file parser is a fallback: the first value wins, ``Match All`` applies
in order, and other ``Match`` blocks are ignored.
"""

from __future__ import annotations

from typing import Callable, Optional

_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "pubkeyauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "x11forwarding": "no",
    "allowtcpforwarding": "yes",
    "allowagentforwarding": "yes",
    "kbdinteractiveauthentication": "yes",
    "challengeresponseauthentication": "yes",
    "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2",
}


def strip_comment(line: str) -> str:
    quote: Optional[str] = None
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            continue
        if char == "#":
            return line[:index]
    return line


def parse_sshd_t(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    repeated: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key = parts[0].lower()
        value = parts[1].strip()
        if key not in values:
            values[key] = value
        else:
            repeated.setdefault(key, [values[key]]).append(value)
    for key, items in repeated.items():
        if key in {"port", "listenaddress", "hostkey", "authorizedkeysfile"}:
            values[key] = " ".join(items)
    return values


def apply_defaults(values: dict[str, str]) -> dict[str, str]:
    merged = dict(_DEFAULTS)
    merged.update(values)
    return merged


def parse_sshd_config(
    text: str,
    read_file: Callable[[str], Optional[str]],
    glob_paths: Callable[[str], list[str]],
) -> tuple[dict[str, str], list[str]]:
    notes: list[str] = []
    values: dict[str, str] = {}
    seen_includes: set[str] = set()

    def parse_lines(body: str) -> None:
        in_match = False
        match_all = False
        for raw in body.splitlines():
            line = strip_comment(raw).strip()
            if not line:
                continue
            parts = line.split(None, 1)
            key = parts[0].lower()
            value = parts[1].strip() if len(parts) > 1 else ""
            if key == "match":
                in_match = True
                match_all = value.lower() == "all"
                if not match_all:
                    notes.append("ignored non-global Match block")
                continue
            if in_match and not match_all:
                continue
            if key == "include":
                for pattern in value.split():
                    for path in glob_paths(pattern):
                        if path in seen_includes:
                            continue
                        seen_includes.add(path)
                        included = read_file(path)
                        if included is None:
                            notes.append(f"include unreadable: {path}")
                            continue
                        parse_lines(included)
                continue
            if key not in values:
                values[key] = value

    parse_lines(text)
    return values, notes


def protocol_is_unsafe(value: str) -> bool:
    tokens = [part for part in value.replace(",", " ").split() if part]
    return "1" in tokens
