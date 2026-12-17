"""Versions, TOML, config, state, and report contracts."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from secops_audit.config import (
    load_config_file,
    load_inventory,
    resolve_config,
)
from secops_audit.errors import UsageError
from secops_audit.models import Finding, exit_code
from secops_audit.report import render
from secops_audit.state import StateStore, validate_state_dir
from secops_audit.tomlutil import loads as loads_toml
from secops_audit.tomlutil import loads_fallback
from secops_audit.versions import version_eq, version_lt

ROOT = Path(__file__).resolve().parents[1]


class VersionTests(unittest.TestCase):
    def test_ordering(self) -> None:
        self.assertTrue(version_lt("1.0", "1.1"))
        self.assertTrue(version_lt("1:1.0", "2:0.1"))
        self.assertFalse(version_lt("2:0.1", "1:9.0"))
        self.assertTrue(version_lt("1.0~rc1", "1.0"))
        self.assertTrue(version_lt("1.9", "1.10"))
        self.assertFalse(version_lt("1.10", "1.9"))
        self.assertTrue(version_lt("1.0", "1.0+dfsg"))
        self.assertTrue(version_eq("1.0-1", "1.0-1"))
        self.assertFalse(version_eq("1.0-1", "1.0-2"))

    def test_matches_dpkg_when_present(self) -> None:
        if shutil.which("dpkg") is None:
            self.skipTest("dpkg is not installed")
        pairs = [
            ("1.0", "1.1"),
            ("1.0~rc1", "1.0"),
            ("1.9", "1.10"),
            ("1.0", "1.0+dfsg"),
            ("2:1.0-1", "1:9.0-1"),
            ("1.0-1", "1.0"),
        ]
        for left, right in pairs:
            completed = subprocess.run(
                ["dpkg", "--compare-versions", left, "lt", right],
                check=False,
            )
            self.assertEqual(version_lt(left, right), completed.returncode == 0, (left, right))


class TomlTests(unittest.TestCase):
    def test_example_matches_tomllib(self) -> None:
        text = (ROOT / "examples" / "config.example.toml").read_text(encoding="utf-8")
        fallback = loads_fallback(text)
        native = loads_toml(text)
        self.assertEqual(fallback, native)
        self.assertEqual(fallback["profile"], "standard")
        self.assertEqual(fallback["network_firewall"]["reverse_tunnels"][0]["port"], 15432)
        self.assertEqual(fallback["web_logs"]["sources"][0]["type"], "caddy")

    def test_rejects_array_of_tables(self) -> None:
        with self.assertRaises(Exception):
            loads_fallback("[[items]]\nname = 'a'\n")


class ConfigTests(unittest.TestCase):
    def test_examples_load(self) -> None:
        loaded = load_config_file(str(ROOT / "examples" / "config.example.json"))
        self.assertEqual(loaded["origin_exposure"]["origins"][0]["ip"], "203.0.113.10")
        hosts = load_inventory(str(ROOT / "examples" / "inventory.example.json"))
        self.assertEqual(hosts[0]["target"], "audit@edge-a.example.com")
        self.assertEqual(hosts[1]["port"], 2222)
        feed = json.loads((ROOT / "examples" / "threat-intel.example.json").read_text(encoding="utf-8"))
        self.assertEqual(feed["indicators"]["ips"][0]["value"], "203.0.113.66")

    def test_explicit_config_beats_embedded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({"profile": "deep", "format": "json"}), encoding="utf-8")
            resolved = resolve_config(
                config_path=str(path),
                embedded={"profile": "quick", "format": "text"},
                profile="standard",
            )
        self.assertEqual(resolved["profile"], "standard")
        self.assertEqual(resolved["format"], "json")

    def test_bad_target(self) -> None:
        with self.assertRaises(UsageError):
            load_inventory  # silence unused if the next line fails early
            from secops_audit.config import normalize_target

            normalize_target({"target": "user host"})


class StateTests(unittest.TestCase):
    def test_rejects_exact_tmp(self) -> None:
        with self.assertRaises(UsageError):
            validate_state_dir("/tmp")

    def test_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp, "host.example.com")
            self.assertFalse(store.loaded_existing)
            store.put("passwd", {"root": {"uid": "0"}})
            store.save()
            again = StateStore(tmp, "host.example.com")
            self.assertTrue(again.loaded_existing)
            self.assertEqual(again.section("passwd")["items"]["root"]["uid"], "0")


class ReportTests(unittest.TestCase):
    def test_exit_codes_and_markdown(self) -> None:
        self.assertEqual(exit_code([Finding("a", "m", "info", "low", "note")]), 0)
        self.assertEqual(exit_code([Finding("a", "m", "warn", "medium", "note")]), 1)
        self.assertEqual(exit_code([Finding("a", "m", "fail", "high", "note")]), 2)
        self.assertEqual(exit_code([Finding("a", "m", "pass", "info", "ok")], runtime_error=True), 3)
        from datetime import datetime, timezone

        from secops_audit.report import build_report

        report = build_report(
            [Finding("ssh.x11_forwarding", "ssh_auth", "info", "low", "X11 is on")],
            {"hostname": "host.example.com", "os": "Example", "kernel": "0", "arch": "x", "is_root": False, "python": "3"},
            datetime(2026, 1, 1, tzinfo=timezone.utc),
            "quick",
        )
        text = render(report, "markdown")
        self.assertIn("PASS", text)
        self.assertIn("ssh.x11_forwarding", text)
        self.assertTrue(render(report, "json").startswith("{"))


if __name__ == "__main__":
    unittest.main()
