"""CLI exit codes, listing, and the SSH bundle."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from secops_audit.cli import main
from secops_audit.remote import build_bundle, remote_shell, ssh_argv

ROOT = Path(__file__).resolve().parents[1]


def _run(argv: list[str]) -> tuple[int, str, str]:
    stdout = StringIO()
    stderr = StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    def test_list_help_and_usage(self) -> None:
        code, out, _err = _run(["--list-checks"])
        self.assertEqual(code, 0)
        self.assertIn("ssh_auth", out)
        self.assertIn("ssh.permit_root_login", out)
        self.assertIn("intrusion_indicators", out)
        code, out, _err = _run(["--list-checks", "--format", "json"])
        payload = json.loads(out)
        ids = {item["id"] for item in payload["checks"]}
        self.assertIn("persist.passwd", ids)
        self.assertIn("intel.web_signatures", ids)
        self.assertIn("github.visibility", ids)
        self.assertIn("github.secrets", ids)
        self.assertEqual(_run(["--help"])[0], 0)
        self.assertEqual(_run(["--version"])[0], 0)
        self.assertEqual(_run(["--only", "not-a-module"])[0], 3)
        self.assertEqual(_run(["--state-dir", "/tmp", "--only", "threat_intel"])[0], 3)

    def test_threat_intel_without_feed_is_clean(self) -> None:
        code, out, _err = _run(["--only", "threat_intel", "--profile", "quick", "--format", "json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertTrue(report["checks"])
        self.assertTrue(all(item["status"] == "skipped" for item in report["checks"]))

    def test_missing_feed_is_usage(self) -> None:
        code, _out, err = _run(["--threat-intel", "/no/such/threat-intel.json", "--only", "threat_intel"])
        self.assertEqual(code, 3)
        self.assertIn("threat intel", err)

    def test_bundled_refuses_nested_target(self) -> None:
        previous = os.environ.get("SECOPS_AUDIT_BUNDLED")
        os.environ["SECOPS_AUDIT_BUNDLED"] = "1"
        try:
            code, _out, err = _run(["--target", "audit@edge-a.example.com", "--only", "threat_intel"])
        finally:
            if previous is None:
                os.environ.pop("SECOPS_AUDIT_BUNDLED", None)
            else:
                os.environ["SECOPS_AUDIT_BUNDLED"] = previous
        self.assertEqual(code, 3)
        self.assertIn("nested", err)

    def test_remote_quoting(self) -> None:
        shell = remote_shell(["--state-dir", "$(touch pwned)", "--profile", "quick"], sudo=False)
        self.assertIn("'$(touch pwned)'", shell)
        argv = ssh_argv(
            target="audit@edge-a.example.com",
            port=22,
            key=None,
            jump="jump@bastion.example.com",
            strict="accept-new",
            connect_timeout=20,
            remote_command=shell,
        )
        self.assertEqual(argv[0], "ssh")
        self.assertIn("BatchMode=yes", argv)
        self.assertNotIn("shell=True", " ".join(argv))

    def test_bundle_lists_checks(self) -> None:
        script = build_bundle({"profile": "quick", "targets": []}, None)
        completed = subprocess.run(
            [sys.executable, "-", "--list-checks", "--format", "json"],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-500:])
        payload = json.loads(completed.stdout)
        self.assertTrue(any(item["id"] == "ssh.permit_root_login" for item in payload["checks"]))

    def test_local_quick_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / "report.json")
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "secops_audit",
                    "--profile",
                    "quick",
                    "--format",
                    "json",
                    "--output",
                    output,
                    "--only",
                    "threat_intel",
                ],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr[-400:])


if __name__ == "__main__":
    unittest.main()
