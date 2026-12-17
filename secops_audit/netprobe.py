"""Optional HTTP, TLS, and TCP probes for origin checks.

These run only when the operator configures origin targets. Nothing else
in the audit opens a network connection.
"""

from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Optional

_UNSAFE = re.compile(r"[\r\n\x00]")


def parse_not_after(value: str) -> datetime:
    text = re.sub(r"\s+", " ", value.strip())
    if text.endswith(" GMT"):
        text = text[: -4]
    parsed = datetime.strptime(text, "%b %d %H:%M:%S %Y")
    return parsed.replace(tzinfo=timezone.utc)


def cert_days_remaining(not_after: str, now: datetime) -> float:
    expires = parse_not_after(not_after)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return (expires - now.astimezone(timezone.utc)).total_seconds() / 86400.0


def subject_common_name(cert: dict[str, Any]) -> str:
    names: list[str] = []
    for rdn in cert.get("subject") or ():
        for key, value in rdn:
            if key == "commonName":
                names.append(str(value))
    return ",".join(names)


def _ascii_host(host: str) -> str:
    try:
        host.encode("ascii")
        return host
    except UnicodeEncodeError:
        return host.encode("idna").decode("ascii")


def _invalid_target(value: str) -> bool:
    return bool(_UNSAFE.search(value)) or not value.strip()


class NetProbe:
    """Real sockets. Tests substitute :class:`ScriptedProbe`."""

    def tcp(self, ip: str, port: int, timeout: float) -> dict[str, Any]:
        if _invalid_target(ip):
            return {"reachable": False, "error": "invalid target"}
        try:
            with socket.create_connection((ip, int(port)), timeout=timeout):
                return {"reachable": True, "error": None}
        except OSError as exc:
            return {"reachable": False, "error": exc.__class__.__name__}

    def tls(
        self,
        address: str,
        port: int,
        timeout: float,
        server_hostname: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        name = server_hostname or address
        empty = {
            "reachable": False,
            "validated": False,
            "days_remaining": None,
            "not_after": None,
            "subject": None,
            "error": None,
        }
        if _invalid_target(address) or _invalid_target(name):
            empty["error"] = "invalid target"
            return empty
        context = ssl.create_default_context()
        try:
            with socket.create_connection((address, int(port)), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=name) as tls_sock:
                    cert = tls_sock.getpeercert()
        except ssl.SSLError as exc:
            empty["reachable"] = True
            empty["error"] = exc.__class__.__name__
            return empty
        except OSError as exc:
            empty["error"] = exc.__class__.__name__
            return empty
        not_after = cert.get("notAfter") if isinstance(cert, dict) else None
        days = None
        if isinstance(not_after, str):
            days = cert_days_remaining(not_after, now or datetime.now(timezone.utc))
        return {
            "reachable": True,
            "validated": True,
            "days_remaining": days,
            "not_after": not_after,
            "subject": subject_common_name(cert if isinstance(cert, dict) else {}),
            "error": None,
        }

    def http(
        self,
        ip: str,
        port: int,
        host: str,
        use_tls: bool,
        timeout: float,
        server_hostname: Optional[str] = None,
        path: str = "/",
    ) -> dict[str, Any]:
        if _invalid_target(ip) or _invalid_target(host) or _UNSAFE.search(path):
            return {"reachable": False, "status": None, "error": "invalid target"}
        if not path.startswith("/"):
            path = "/" + path
        try:
            raw = socket.create_connection((ip, int(port)), timeout=timeout)
        except OSError as exc:
            return {"reachable": False, "status": None, "error": exc.__class__.__name__}
        try:
            sock: Any = raw
            if use_tls:
                context = ssl._create_unverified_context()
                sock = context.wrap_socket(raw, server_hostname=server_hostname or host)
            header_host = _ascii_host(host)
            payload = (
                f"GET {path} HTTP/1.0\r\n"
                f"Host: {header_host}\r\n"
                "User-Agent: secops-audit\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            )
            sock.sendall(payload.encode("ascii", "strict"))
            buffer = b""
            while b"\r\n" not in buffer and len(buffer) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                buffer += chunk
        except OSError as exc:
            return {"reachable": True, "status": None, "error": exc.__class__.__name__}
        finally:
            try:
                raw.close()
            except OSError:
                pass
        line = buffer.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        parts = line.split()
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
        return {"reachable": True, "status": status, "error": None if status is not None else "bad response"}


class ScriptedProbe(NetProbe):
    """Deterministic probe for tests. Keys are (address, port) or (address, port, name)."""

    def __init__(
        self,
        http: Optional[dict[tuple[Any, ...], dict[str, Any]]] = None,
        tls: Optional[dict[tuple[Any, ...], dict[str, Any]]] = None,
        tcp: Optional[dict[tuple[Any, ...], dict[str, Any]]] = None,
    ) -> None:
        self._http = http or {}
        self._tls = tls or {}
        self._tcp = tcp or {}
        self.calls: list[tuple[Any, ...]] = []

    def tcp(self, ip: str, port: int, timeout: float) -> dict[str, Any]:
        del timeout
        self.calls.append(("tcp", ip, port))
        return dict(self._tcp[(ip, port)])

    def tls(
        self,
        address: str,
        port: int,
        timeout: float,
        server_hostname: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> dict[str, Any]:
        del timeout, now
        name = server_hostname or address
        self.calls.append(("tls", address, port, name))
        key = (address, port, name)
        if key not in self._tls:
            key = (address, port)
        return dict(self._tls[key])

    def http(
        self,
        ip: str,
        port: int,
        host: str,
        use_tls: bool,
        timeout: float,
        server_hostname: Optional[str] = None,
        path: str = "/",
    ) -> dict[str, Any]:
        del timeout, server_hostname, path
        self.calls.append(("http", ip, port, host, use_tls))
        return dict(self._http[(ip, port, use_tls)])
