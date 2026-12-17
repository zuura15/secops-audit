"""Docker inspect parsers. They only interpret JSON the caller already collected."""

from __future__ import annotations

import json
from typing import Any, Optional


def extract_json_array(text: str) -> list[Any]:
    stripped = text.strip()
    if not stripped:
        return []
    start = stripped.find("[")
    end = stripped.rfind("]")
    if start == -1 or end <= start:
        loaded = json.loads(stripped)
    else:
        loaded = json.loads(stripped[start : end + 1])
    if isinstance(loaded, dict):
        return [loaded]
    if isinstance(loaded, list):
        return loaded
    raise ValueError("docker inspect did not return a list")


def _host(container: dict[str, Any]) -> dict[str, Any]:
    host = container.get("HostConfig")
    return host if isinstance(host, dict) else {}


def _config(container: dict[str, Any]) -> dict[str, Any]:
    config = container.get("Config")
    return config if isinstance(config, dict) else {}


def container_name(container: dict[str, Any]) -> str:
    name = str(container.get("Name") or container.get("Id") or "unknown")
    return name[1:] if name.startswith("/") else name


def is_privileged(container: dict[str, Any]) -> bool:
    return bool(_host(container).get("Privileged"))


def runs_as_root(container: dict[str, Any]) -> bool:
    user = str(_config(container).get("User") or "").strip()
    return user in {"", "0", "root", "0:0", "root:root"}


def host_network(container: dict[str, Any]) -> bool:
    return str(_host(container).get("NetworkMode") or "") == "host"


def host_pid(container: dict[str, Any]) -> bool:
    return str(_host(container).get("PidMode") or "") == "host"


def mounts_docker_socket(container: dict[str, Any]) -> bool:
    mounts = container.get("Mounts") or []
    if isinstance(mounts, list):
        for mount in mounts:
            if not isinstance(mount, dict):
                continue
            source = str(mount.get("Source") or "")
            destination = str(mount.get("Destination") or "")
            if source.endswith("docker.sock") or destination.endswith("docker.sock"):
                return True
    binds = _host(container).get("Binds") or []
    if isinstance(binds, list):
        for bind in binds:
            if "docker.sock" in str(bind):
                return True
    return False


def published_ports(container: dict[str, Any]) -> list[dict[str, Any]]:
    bindings = _host(container).get("PortBindings") or {}
    found: list[dict[str, Any]] = []
    if not isinstance(bindings, dict):
        return found
    for container_port, entries in bindings.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            host_ip = str(entry.get("HostIp") or "")
            host_port = str(entry.get("HostPort") or "")
            public = host_ip in {"", "0.0.0.0", "::", "[::]"}
            found.append(
                {
                    "container_port": str(container_port),
                    "host_ip": host_ip or "0.0.0.0",
                    "host_port": host_port,
                    "public": public,
                }
            )
    return found


def summarize_container(container: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": container_name(container),
        "image": str(_config(container).get("Image") or ""),
        "privileged": is_privileged(container),
        "root": runs_as_root(container),
        "host_network": host_network(container),
        "host_pid": host_pid(container),
        "docker_socket": mounts_docker_socket(container),
        "ports": published_ports(container),
    }


def docker_unavailable_reason(stderr: str, returncode: int) -> Optional[str]:
    if returncode == 0:
        return None
    text = (stderr or "").strip()
    lowered = text.lower()
    if "permission denied" in lowered or "got permission denied" in lowered:
        return "docker socket is not readable by this user"
    if "cannot connect" in lowered or "is the docker daemon running" in lowered:
        return "docker daemon is not reachable"
    return text[:240] or f"docker command failed with exit {returncode}"
