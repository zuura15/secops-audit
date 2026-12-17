"""Parsers for passwd, group, sudoers, and authorized_keys."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Optional

NON_LOGIN_SHELLS = {
    "",
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
    "/bin/nologin",
    "/usr/bin/nologin",
}

_KEY_TYPE = re.compile(
    r"^(?:ssh-|ecdsa-|sk-ssh-|sk-ecdsa-)"
)
_PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "docker", "disk", "shadow", "root"}
_NOPASSWD_ALL = re.compile(r"NOPASSWD:\s*ALL\b", re.IGNORECASE)
_USER_ALL = re.compile(r"^ALL\b")


def parse_passwd(text: str) -> dict[str, dict[str, str]]:
    users: dict[str, dict[str, str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _pw, uid, gid, gecos, home, shell = parts[:7]
        if not name or name in users:
            continue
        users[name] = {
            "uid": uid,
            "gid": gid,
            "gecos": gecos,
            "home": home,
            "shell": shell,
        }
    return users


def parse_group(text: str) -> dict[str, dict[str, object]]:
    groups: dict[str, dict[str, object]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            continue
        name, _pw, gid, members = parts[0], parts[1], parts[2], parts[3]
        member_list = sorted({item for item in members.split(",") if item})
        if not name or name in groups:
            continue
        groups[name] = {"gid": gid, "members": member_list}
    return groups


def privileged_memberships(groups: dict[str, dict[str, object]]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for name, info in groups.items():
        if name not in _PRIVILEGED_GROUPS:
            continue
        members = info.get("members") or []
        if isinstance(members, list) and members:
            found[name] = list(members)
    return found


def login_users(users: dict[str, dict[str, str]]) -> list[tuple[str, dict[str, str]]]:
    selected = []
    for name, info in users.items():
        shell = info.get("shell", "")
        if name == "root" or shell not in NON_LOGIN_SHELLS:
            if shell in NON_LOGIN_SHELLS and name != "root":
                continue
            selected.append((name, info))
    return selected


def _tokens(line: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    quote: Optional[str] = None
    for char in line:
        if quote:
            buf.append(char)
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            buf.append(char)
            continue
        if char.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
            continue
        buf.append(char)
    if buf:
        tokens.append("".join(buf))
    return tokens


def fingerprint_blob(blob: str) -> Optional[str]:
    try:
        raw = base64.b64decode(blob.encode("ascii"), validate=False)
    except (ValueError, UnicodeError):
        return None
    if not raw:
        return None
    digest = hashlib.sha256(raw).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def parse_authorized_keys(text: str) -> list[dict[str, str]]:
    keys: list[dict[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = _tokens(line)
        index = None
        for position, token in enumerate(tokens):
            if _KEY_TYPE.match(token):
                index = position
                break
        if index is None or index + 1 >= len(tokens):
            keys.append(
                {
                    "type": "",
                    "fingerprint": "",
                    "comment": "",
                    "options": "",
                    "error": "unparsed",
                }
            )
            continue
        blob = tokens[index + 1]
        comment = " ".join(tokens[index + 2 :])
        options = tokens[0] if index > 0 else ""
        fingerprint = fingerprint_blob(blob) or ""
        keys.append(
            {
                "type": tokens[index],
                "fingerprint": fingerprint,
                "comment": comment,
                "options": options,
                "error": "" if fingerprint else "bad-blob",
            }
        )
    return keys


def expand_authorized_keys_path(pattern: str, user: str, home: str) -> str:
    expanded = pattern.replace("%%", "%").replace("%h", home).replace("%u", user)
    if expanded.startswith("/"):
        return expanded
    return home.rstrip("/") + "/" + expanded.lstrip("/")


def parse_sudoers(text: str) -> list[dict[str, str]]:
    rules: list[dict[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        kind = "rule"
        lowered = line.lower()
        if lowered.startswith("@include") or lowered.startswith("#include") or lowered.startswith("@includedir"):
            kind = "include"
        elif lowered.startswith("defaults"):
            kind = "defaults"
        risk = "none"
        if kind == "rule" and _NOPASSWD_ALL.search(line):
            risk = "critical" if _USER_ALL.match(line) else "medium"
        rules.append({"kind": kind, "raw": line, "risk": risk})
    return rules


def hosts_entries(text: str) -> list[str]:
    entries: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            entries.append(re.sub(r"\s+", " ", line))
    return entries
