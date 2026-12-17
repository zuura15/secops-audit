"""Parser fixtures for sshd, auth, sockets, firewalls, logs, and docker."""

from __future__ import annotations

import json
import unittest

from secops_audit.parsers.accesslog import analyze_events, compile_probes, parse_log
from secops_audit.parsers.accesslog import PROBE_SIGNATURES
from secops_audit.parsers.accounts import fingerprint_blob, parse_authorized_keys, parse_sudoers
from secops_audit.parsers.authlog import parse_auth_text
from secops_audit.parsers.docker import summarize_container
from secops_audit.parsers.firewall import assess_firewall, parse_iptables, parse_nft, parse_ufw
from secops_audit.parsers.listeners import parse_ss
from secops_audit.parsers.sshd import apply_defaults, parse_sshd_config, parse_sshd_t
from tests.support import NOW


class SshdTests(unittest.TestCase):
    def test_first_value_and_include_and_match(self) -> None:
        files = {
            "/etc/ssh/sshd_config.d/later.conf": "PasswordAuthentication no\nPermitRootLogin no\n",
        }

        def read_file(path: str):
            return files.get(path)

        def glob_paths(pattern: str):
            if pattern == "/etc/ssh/sshd_config.d/*.conf":
                return ["/etc/ssh/sshd_config.d/later.conf"]
            return []

        text = "\n".join(
            [
                "PasswordAuthentication yes",
                "Include /etc/ssh/sshd_config.d/*.conf",
                "Match User nobody",
                "PermitRootLogin yes",
                "Match All",
                "X11Forwarding yes",
            ]
        )
        values, notes = parse_sshd_config(text, read_file, glob_paths)
        self.assertEqual(values["passwordauthentication"], "yes")
        self.assertEqual(values["permitrootlogin"], "no")
        self.assertEqual(values["x11forwarding"], "yes")
        self.assertTrue(any("Match" in note for note in notes))
        effective = parse_sshd_t("permitrootlogin no\npasswordauthentication no\nmaxauthtries 4\nmaxauthtries 6\n")
        self.assertEqual(effective["permitrootlogin"], "no")
        self.assertEqual(effective["maxauthtries"], "4")
        self.assertEqual(apply_defaults({})["passwordauthentication"], "yes")


class AuthAndSocketTests(unittest.TestCase):
    def test_auth_and_ss(self) -> None:
        text = "\n".join(
            [
                "Jun 15 11:00:00 host sshd[1]: Failed password for root from 203.0.113.10 port 22 ssh2",
                "Jun 15 11:05:00 host sshd[1]: Accepted publickey for alice from 203.0.113.20 port 22 ssh2",
                "Jun 15 11:06:00 host sudo[2]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
                "Jan 15 11:00:00 host sshd[1]: Failed password for root from 198.51.100.9 port 22 ssh2",
            ]
        )
        events = parse_auth_text(text, NOW, window_hours=24)
        kinds = {event["kind"] for event in events}
        self.assertIn("failed", kinds)
        self.assertIn("accepted", kinds)
        self.assertIn("sudo", kinds)
        self.assertTrue(all(event["ip"] != "198.51.100.9" for event in events if event["kind"] == "failed"))
        listeners = parse_ss(
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
            "tcp LISTEN 0 128 127.0.0.1:15432 0.0.0.0:*\n"
            "udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:*\n"
        )
        by_port = {item["port"]: item["exposure"] for item in listeners}
        self.assertEqual(by_port[22], "public")
        self.assertEqual(by_port[15432], "loopback")
        self.assertEqual(by_port[68], "public")


class FirewallAndDockerTests(unittest.TestCase):
    def test_firewall_verdicts(self) -> None:
        ufw = parse_ufw("Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n")
        verdict = assess_firewall(ufw, {"available": False}, {"available": False}, {"available": False})
        self.assertEqual(verdict["status"], "pass")
        open_ufw = parse_ufw("Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n")
        open_verdict = assess_firewall(open_ufw, {"available": False}, {"available": False}, {"available": False})
        self.assertEqual(open_verdict["status"], "warn")
        nft = parse_nft("chain input { type filter hook input priority 0; policy drop; }")
        self.assertEqual(assess_firewall({"available": False}, nft, {"available": False}, {"available": False})["status"], "pass")
        ipt = parse_iptables("-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n")
        ip6 = parse_iptables("-P INPUT ACCEPT\n")
        mixed = assess_firewall({"available": False}, {"available": False}, ipt, ip6)
        self.assertIn(mixed["status"], {"pass", "warn"})

    def test_docker_summary(self) -> None:
        raw = {
            "Name": "/evil",
            "Config": {"User": "", "Image": "example"},
            "HostConfig": {
                "Privileged": True,
                "NetworkMode": "host",
                "PidMode": "host",
                "Binds": ["/var/run/docker.sock:/var/run/docker.sock"],
                "PortBindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "80"}]},
            },
            "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"}],
        }
        summary = summarize_container(raw)
        self.assertTrue(summary["privileged"])
        self.assertTrue(summary["root"])
        self.assertTrue(summary["host_network"])
        self.assertTrue(summary["host_pid"])
        self.assertTrue(summary["docker_socket"])
        self.assertTrue(any(port["public"] for port in summary["ports"]))


class LogAndKeyTests(unittest.TestCase):
    def test_logs_and_keys(self) -> None:
        caddy = json.dumps(
            {
                "ts": NOW.timestamp(),
                "status": 200,
                "request": {"remote_ip": "203.0.113.8", "uri": "/.env", "headers": {"User-Agent": ["ExampleBadScanner/1.0"]}},
            }
        )
        nginx = '203.0.113.8 - - [15/Jun/2026:11:00:00 +0000] "GET /wp-login.php HTTP/1.1" 404 1 "-" "ExampleBadScanner/1.0"'
        jsonl = json.dumps(
            {
                "client_ip": "203.0.113.8",
                "path": "/health",
                "status": 500,
                "user_agent": "ok",
                "timestamp": "2026-06-15T11:00:00Z",
            }
        )
        caddy_events, _ = parse_log(caddy + "\n", "caddy", "caddy")
        nginx_events, _ = parse_log(nginx + "\n", "nginx", "nginx")
        json_events, _ = parse_log(
            jsonl + "\n",
            "jsonl",
            "app",
            {"ip": "client_ip", "path": "path", "status": "status", "ua": "user_agent", "time": "timestamp"},
        )
        self.assertEqual(caddy_events[0].path, "/.env")
        self.assertEqual(nginx_events[0].path, "/wp-login.php")
        self.assertEqual(json_events[0].status, 500)
        probes, errors = compile_probes(PROBE_SIGNATURES)
        self.assertEqual(errors, [])
        analysis = analyze_events(
            caddy_events,
            probes=probes,
            min_requests=1,
            error_4xx_pct=50,
            error_5xx_pct=5,
            probe_high_count=50,
            min_probe_count=1,
        )
        self.assertNotEqual(analysis["probes"]["status"], "pass")
        blob = parse_authorized_keys("ssh-ed25519 " + __import__("base64").b64encode(b"abc").decode() + " laptop")
        self.assertTrue(blob[0]["fingerprint"].startswith("SHA256:"))
        self.assertTrue(fingerprint_blob(__import__("base64").b64encode(b"abc").decode()))
        rules = parse_sudoers("alice ALL=(ALL) NOPASSWD: ALL\nALL ALL=(ALL) NOPASSWD: ALL\n")
        self.assertEqual([rule["risk"] for rule in rules], ["medium", "critical"])


if __name__ == "__main__":
    unittest.main()
