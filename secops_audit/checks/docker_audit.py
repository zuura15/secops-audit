"""Docker container privilege, namespace, socket, and published-port checks."""

from __future__ import annotations

from typing import Any

from secops_audit.checks.base import CheckModule, by_id, result, skipped
from secops_audit.facts import docker_state, firewall
from secops_audit.models import CheckSpec
from secops_audit.parsers.firewall import assess_firewall

MODULE = "docker"

SPECS = [
    CheckSpec("docker.daemon", MODULE, "Docker is installed and its containers can be inspected.", min_profile="quick"),
    CheckSpec("docker.privileged", MODULE, "No container is running with --privileged.", min_profile="quick"),
    CheckSpec("docker.root_user", MODULE, "Containers running as root.", min_profile="quick"),
    CheckSpec("docker.host_namespaces", MODULE, "Containers sharing the host network or PID namespace.", min_profile="quick"),
    CheckSpec("docker.socket_mount", MODULE, "No container mounts the Docker socket.", min_profile="quick"),
    CheckSpec("docker.published_ports", MODULE, "Docker-published ports that can bypass a host firewall.", min_profile="quick"),
]


class DockerModule(CheckModule):
    name = MODULE
    description = "Privileged containers, root users, host namespaces, socket mounts, and published ports."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        state = docker_state(ctx)
        if not state["available"]:
            reason = state.get("reason") or "Docker is not available."
            remediation = "Add this user to the docker group only if that is acceptable, or run the audit with permission to read the Docker socket."
            return [skipped(spec, reason, remediation if "not installed" not in reason else "") for spec in active.values()]
        containers = state["containers"]
        out = []
        if "docker.daemon" in active:
            if containers:
                out.append(result(active["docker.daemon"], "pass", "info", f"Inspected {len(containers)} container(s).", {"count": len(containers)}))
            else:
                out.append(result(active["docker.daemon"], "pass", "info", "Docker is reachable and has no containers.", {"count": 0}))
        names = [item["name"] for item in containers]

        def names_where(key: str) -> list[str]:
            return [item["name"] for item in containers if item.get(key)]

        if "docker.privileged" in active:
            hit = names_where("privileged")
            if hit:
                out.append(result(active["docker.privileged"], "fail", "high", f"Privileged containers: {', '.join(hit[:8])}.", {"containers": hit}, "Remove --privileged and grant only the capabilities the process needs."))
            else:
                out.append(result(active["docker.privileged"], "pass", "info", "No privileged containers.", {"containers": names}))
        if "docker.root_user" in active:
            hit = names_where("root")
            if hit:
                out.append(result(active["docker.root_user"], "info", "low", f"{len(hit)} container(s) run as root.", {"containers": hit}, "Set a non-root USER in the image when the service can run without root."))
            else:
                out.append(result(active["docker.root_user"], "pass", "info", "No containers are configured to run as root.", {"containers": []}))
        if "docker.host_namespaces" in active:
            host_net = names_where("host_network")
            host_pid = names_where("host_pid")
            details = {"host_network": host_net, "host_pid": host_pid}
            if host_pid:
                out.append(result(active["docker.host_namespaces"], "fail", "high", f"Containers share the host PID namespace: {', '.join(host_pid[:8])}.", details, "Drop host PID mode. It lets a container see and signal host processes."))
            elif host_net:
                out.append(result(active["docker.host_namespaces"], "warn", "medium", f"Containers use the host network: {', '.join(host_net[:8])}.", details, "Use a bridge network unless the service must bind host interfaces directly."))
            else:
                out.append(result(active["docker.host_namespaces"], "pass", "info", "No containers use the host network or PID namespace.", details))
        if "docker.socket_mount" in active:
            hit = names_where("docker_socket")
            if hit:
                out.append(result(active["docker.socket_mount"], "fail", "critical", f"Containers mount the Docker socket: {', '.join(hit[:8])}.", {"containers": hit}, "Remove the docker.sock mount. It is root-equivalent control of the host."))
            else:
                out.append(result(active["docker.socket_mount"], "pass", "info", "No container mounts the Docker socket.", {"containers": []}))
        if "docker.published_ports" in active:
            out.append(_ports(active["docker.published_ports"], ctx, containers))
        return out


def _ports(spec: CheckSpec, ctx: Any, containers: list[dict[str, Any]]) -> Any:
    published = []
    for container in containers:
        for port in container.get("ports") or []:
            if port.get("public"):
                published.append({"container": container["name"], **port})
    snap = firewall(ctx)
    verdict = assess_firewall(snap["ufw"], snap["nft"], snap["iptables"], snap["ip6tables"])
    firewall_on = verdict["status"] == "pass"
    details = {"published": published[:50], "firewall_status": verdict["status"]}
    if not published:
        return result(spec, "pass", "info", "No Docker ports are published on all interfaces.", details)
    if firewall_on:
        return result(spec, "warn", "medium", f"{len(published)} Docker-published port(s) can bypass the host firewall.", details, "Publish ports on 127.0.0.1 when they should not be public. Docker inserts its own iptables rules ahead of UFW.")
    return result(spec, "info", "low", f"{len(published)} Docker port(s) are published on all interfaces.", details, "Bind published ports to 127.0.0.1 when the service should stay local.")
