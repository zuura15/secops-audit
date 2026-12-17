"""Caddy JSON, combined (Nginx/Apache), and generic JSONL log analysis."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

PROBE_SIGNATURES: list[dict[str, str]] = [
    {
        "id": "sensitive-file",
        "pattern": r"(?i)(?:^|[/\\?&])\.env(?:\.[\w.-]*)?(?:$|[/?&#])",
        "severity": "high",
        "description": "Environment file probe",
    },
    {
        "id": "git-metadata",
        "pattern": r"(?i)(?:^|/)\.git(?:/|$)",
        "severity": "medium",
        "description": "Git metadata probe",
    },
    {
        "id": "wordpress",
        "pattern": r"(?i)/wp-login\.php|/xmlrpc\.php",
        "severity": "medium",
        "description": "WordPress login or XML-RPC probe",
    },
    {
        "id": "phpunit",
        "pattern": r"(?i)phpunit",
        "severity": "high",
        "description": "PHPUnit eval probe",
    },
    {
        "id": "path-traversal",
        "pattern": r"(?i)(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)+|/etc/passwd\b",
        "severity": "high",
        "description": "Path traversal probe",
    },
    {
        "id": "ssrf-metadata",
        "pattern": r"(?i)169\.254\.169\.254|metadata\.google\.internal|fd00:ec2::254",
        "severity": "critical",
        "description": "Cloud metadata SSRF probe",
    },
    {
        "id": "sql-union",
        "pattern": r"(?i)union(?:\+|%20|\s)+select\b",
        "severity": "high",
        "description": "SQL injection probe",
    },
    {
        "id": "cgi-bin",
        "pattern": r"(?i)/cgi-bin/",
        "severity": "medium",
        "description": "CGI probe",
    },
    {
        "id": "solr-admin",
        "pattern": r"(?i)/solr/admin",
        "severity": "high",
        "description": "Solr admin probe",
    },
    {
        "id": "actuator",
        "pattern": r"(?i)/actuator(?:/|$|\?)",
        "severity": "medium",
        "description": "Spring Actuator probe",
    },
    {
        "id": "prompt-inject",
        "pattern": r"(?i)ignore(?:\+|%20|\s)+previous(?:\+|%20|\s)+instructions|<\|im_start\|>|you are now dan\b",
        "severity": "high",
        "description": "Prompt-injection probe",
    },
]

_COMBINED = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "
    r'"(?P<method>\S+) (?P<target>\S+) [^"]*" '
    r"(?P<status>\d{3}) \S+ \"[^\"]*\" \"(?P<ua>[^\"]*)\""
)
_NGINX_TIME = "%d/%b/%Y:%H:%M:%S %z"
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class WebEvent:
    source: str
    ip: str
    path: str
    query: str
    status: Optional[int]
    ua: str
    ts: Optional[datetime]

    @property
    def target(self) -> str:
        if self.query:
            return f"{self.path}?{self.query}"
        return self.path


def parse_time(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        stamp = float(value)
        if stamp > 10_000_000_000:
            stamp /= 1000.0
        try:
            return datetime.fromtimestamp(stamp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    try:
        parsed = datetime.strptime(text, _NGINX_TIME)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        pass
    iso = text.replace("Z", "+00:00")
    if re.search(r"[+-]\d{4}$", iso):
        iso = iso[:-2] + ":" + iso[-2:]
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _status(value: Any) -> Optional[int]:
    try:
        code = int(value)
    except (TypeError, ValueError):
        return None
    if 100 <= code <= 599:
        return code
    return None


def _split_target(target: str) -> tuple[str, str]:
    path, _, query = target.partition("?")
    return path or "/", query


def _user_agent(headers: Any) -> str:
    if not isinstance(headers, dict):
        return ""
    raw = headers.get("User-Agent", headers.get("user-agent", ""))
    if isinstance(raw, list):
        return str(raw[0]) if raw else ""
    return str(raw or "")


def parse_caddy_line(line: str, source: str) -> Optional[WebEvent]:
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    request = obj.get("request") if isinstance(obj.get("request"), dict) else {}
    ip = str(request.get("remote_ip") or request.get("client_ip") or obj.get("remote_ip") or "")
    uri = str(request.get("uri") or obj.get("uri") or "")
    path, query = _split_target(uri)
    status = _status(obj.get("status", obj.get("status_code")))
    moment = parse_time(obj.get("ts", obj.get("timestamp", obj.get("time"))))
    return WebEvent(
        source=source,
        ip=ip,
        path=path,
        query=query,
        status=status,
        ua=_user_agent(request.get("headers")),
        ts=moment,
    )


def parse_combined_line(line: str, source: str) -> Optional[WebEvent]:
    match = _COMBINED.match(line)
    if not match:
        return None
    path, query = _split_target(match.group("target"))
    return WebEvent(
        source=source,
        ip=match.group("ip"),
        path=path,
        query=query,
        status=_status(match.group("status")),
        ua=match.group("ua"),
        ts=parse_time(match.group("time")),
    )


def parse_jsonl_line(line: str, source: str, fields: dict[str, str]) -> Optional[WebEvent]:
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    def pick(name: str, defaults: tuple[str, ...]) -> Any:
        custom = fields.get(name)
        if custom and custom in obj:
            return obj.get(custom)
        for key in defaults:
            if key in obj:
                return obj.get(key)
        return None

    target = str(pick("path", ("path", "uri", "url", "request")) or "")
    path, query = _split_target(target)
    return WebEvent(
        source=source,
        ip=str(pick("ip", ("ip", "client_ip", "remote_ip", "remote_addr")) or ""),
        path=path,
        query=query,
        status=_status(pick("status", ("status", "status_code", "code"))),
        ua=str(pick("ua", ("user_agent", "ua", "agent")) or ""),
        ts=parse_time(pick("time", ("timestamp", "time", "ts", "@timestamp"))),
    )


def parse_log(text: str, kind: str, source: str, fields: Optional[dict[str, str]] = None) -> tuple[list[WebEvent], int]:
    events: list[WebEvent] = []
    malformed = 0
    mapping = fields or {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if len(line) > 8192:
            line = line[:8192]
        if kind == "caddy":
            event = parse_caddy_line(line, source)
        elif kind in {"nginx", "apache", "combined"}:
            event = parse_combined_line(line, source)
        elif kind == "jsonl":
            event = parse_jsonl_line(line, source, mapping)
        else:
            raise ValueError(f"unknown log type {kind!r}")
        if event is None:
            malformed += 1
            continue
        events.append(event)
        if len(events) > 50_000:
            events = events[-50_000:]
    return events, malformed


def in_window(events: list[WebEvent], now: datetime, hours: float) -> tuple[list[WebEvent], int]:
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    cutoff = now - timedelta(hours=hours)
    kept: list[WebEvent] = []
    undated = 0
    for event in events:
        if event.ts is None:
            undated += 1
            kept.append(event)
            continue
        moment = event.ts if event.ts.tzinfo else event.ts.replace(tzinfo=timezone.utc)
        if moment >= cutoff:
            kept.append(event)
    return kept, undated


def compile_probes(probes: list[dict[str, str]]) -> tuple[list[dict[str, Any]], list[str]]:
    compiled: list[dict[str, Any]] = []
    errors: list[str] = []
    for probe in probes:
        pattern = probe.get("pattern") or ""
        ident = probe.get("id") or "custom"
        if len(pattern) > 500:
            errors.append(f"{ident}: pattern is longer than 500 characters")
            continue
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            errors.append(f"{ident}: {exc}")
            continue
        compiled.append({**probe, "regex": regex})
    return compiled, errors


def _class_counts(events: list[WebEvent]) -> dict[str, int]:
    counts = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0, "total": len(events)}
    for event in events:
        code = event.status
        if code is None:
            counts["other"] += 1
        elif 200 <= code < 300:
            counts["2xx"] += 1
        elif 300 <= code < 400:
            counts["3xx"] += 1
        elif 400 <= code < 500:
            counts["4xx"] += 1
        elif 500 <= code < 600:
            counts["5xx"] += 1
        else:
            counts["other"] += 1
    return counts


def analyze_events(
    events: list[WebEvent],
    *,
    probes: list[dict[str, Any]],
    min_requests: int,
    error_4xx_pct: float,
    error_5xx_pct: float,
    probe_high_count: int,
    min_probe_count: int,
    ignore_probe_ids: Optional[set[str]] = None,
) -> dict[str, Any]:
    ignored = ignore_probe_ids or set()
    counts = _class_counts(events)
    total = counts["total"]
    spike_status = "pass"
    spike_severity = "info"
    spike_summary = "Error rate is within the configured thresholds."
    if total == 0:
        spike_status = "info"
        spike_summary = "No requests in the window."
    elif total < min_requests:
        spike_summary = f"{total} requests are below the minimum volume of {min_requests}."
    else:
        pct_5xx = (counts["5xx"] / total) * 100.0
        pct_4xx = (counts["4xx"] / total) * 100.0
        if counts["5xx"] and pct_5xx >= error_5xx_pct:
            spike_status = "fail"
            spike_severity = "high"
            spike_summary = f"5xx rate is {pct_5xx:.1f}% ({counts['5xx']} of {total})."
        elif counts["4xx"] and pct_4xx >= error_4xx_pct:
            spike_status = "warn"
            spike_severity = "medium"
            spike_summary = f"4xx rate is {pct_4xx:.1f}% ({counts['4xx']} of {total})."
        else:
            spike_summary = f"{total} requests, 4xx {counts['4xx']}, 5xx {counts['5xx']}."

    hits: dict[str, dict[str, Any]] = {}
    client_probes: dict[str, int] = {}
    client_errors: dict[str, int] = {}
    for event in events:
        if event.status is not None and event.status >= 400 and event.ip:
            client_errors[event.ip] = client_errors.get(event.ip, 0) + 1
        target = event.target[:8000]
        for probe in probes:
            if probe.get("id") in ignored:
                continue
            found = probe["regex"].search(target)
            if not found:
                continue
            ident = probe.get("id") or "custom"
            bucket = hits.setdefault(
                ident,
                {
                    "id": ident,
                    "severity": probe.get("severity") or "medium",
                    "description": probe.get("description") or ident,
                    "count": 0,
                    "samples": [],
                    "clients": {},
                },
            )
            bucket["count"] += 1
            if event.ip:
                bucket["clients"][event.ip] = bucket["clients"].get(event.ip, 0) + 1
                client_probes[event.ip] = client_probes.get(event.ip, 0) + 1
            if len(bucket["samples"]) < 5:
                bucket["samples"].append(
                    {
                        "path": event.path[:180],
                        "snippet": found.group(0)[:120],
                        "status": event.status,
                        "ip": event.ip,
                    }
                )

    rank = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for bucket in hits.values():
        severity = str(bucket["severity"])
        if severity not in rank:
            severity = "medium"
            bucket["severity"] = severity
        rank[severity] += int(bucket["count"])

    probe_status = "pass"
    probe_severity = "info"
    if rank["critical"]:
        probe_status = "fail"
        probe_severity = "critical"
        probe_summary = f"Critical probe signatures matched {rank['critical']} request(s)."
    elif rank["high"] >= max(probe_high_count, 1):
        probe_status = "fail"
        probe_severity = "high"
        probe_summary = f"High-severity probes matched {rank['high']} request(s)."
    elif rank["high"] >= min_probe_count and rank["high"] > 0:
        probe_status = "warn"
        probe_severity = "medium"
        probe_summary = f"High-severity probes matched {rank['high']} request(s)."
    elif rank["medium"] >= min_probe_count and rank["medium"] > 0:
        probe_status = "warn"
        probe_severity = "medium"
        probe_summary = f"Scanner probes matched {rank['medium']} request(s)."
    elif any(rank.values()):
        probe_status = "info"
        probe_severity = "low"
        probe_summary = "Only low-severity probe patterns matched, or the count is under the minimum."
    else:
        probe_summary = "No probe signatures matched."

    signatures = []
    for bucket in sorted(hits.values(), key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), -item["count"], item["id"])):
        clients = sorted(bucket["clients"].items(), key=lambda item: (-item[1], item[0]))[:5]
        signatures.append(
            {
                "id": bucket["id"],
                "severity": bucket["severity"],
                "description": bucket["description"],
                "count": bucket["count"],
                "samples": bucket["samples"],
                "top_clients": [{"ip": ip, "count": count} for ip, count in clients],
            }
        )

    def top(counter: dict[str, int]) -> list[dict[str, Any]]:
        ordered = sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:10]
        return [{"ip": ip, "count": count} for ip, count in ordered]

    return {
        "counts": counts,
        "spike": {
            "status": spike_status,
            "severity": spike_severity,
            "summary": spike_summary,
        },
        "probes": {
            "status": probe_status,
            "severity": probe_severity,
            "summary": probe_summary,
            "signatures": signatures,
        },
        "clients": {
            "by_probes": top(client_probes),
            "by_errors": top(client_errors),
        },
    }
