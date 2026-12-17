"""GitHub visibility drift, redacted secret matches, and the unconfigured skip."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from secops_audit.githubapi import (
    ScriptedGitHub,
    filename_hit,
    parse_json_documents,
    redact,
    scan_text,
    validate_api_url,
    builtin_patterns,
)
from secops_audit.githubapi import GitHubError
from secops_audit.state import StateStore
from tests.support import NOW, audit, base_host, config, finding


def _token(prefix: str, body: str) -> str:
    return prefix + body


class PatternTests(unittest.TestCase):
    def test_redact_and_matchers_drop_the_secret(self) -> None:
        token = _token("gh" + "p_", "EXAMPLEKEYMATERIAL1234567890")
        aws = _token("AK" + "IA", "EXAMPLEKEYEXAMPL")
        assigned = "s3cret-value-example"
        header = "-----BEGIN OPENSSH PRIVATE KEY-----"
        body = "NOTAREALKEYMATERIAL1234567890"
        patch = "\n".join(
            [
                "diff --git a/notes.txt b/notes.txt",
                "+port = 8080",
                "+" + header,
                "+" + body,
                "+token = \"" + token + "\"",
                "+aws = \"" + aws + "\"",
                "+password = \"" + assigned + "\"",
            ]
        )
        hits = scan_text(patch, builtin_patterns(), limit=20)
        rendered = json.dumps(hits)
        self.assertNotIn(token, rendered)
        self.assertNotIn(aws, rendered)
        self.assertNotIn(assigned, rendered)
        self.assertNotIn(body, rendered)
        self.assertNotIn(header, rendered)
        patterns = {hit["pattern"] for hit in hits}
        self.assertIn("private-key", patterns)
        self.assertIn("github-pat", patterns)
        self.assertIn("aws-access-key", patterns)
        self.assertIn("generic-assignment", patterns)
        self.assertTrue(all(hit["redacted"].endswith("...[REDACTED]") for hit in hits))
        self.assertEqual(redact(token), "ghp_" + "...[REDACTED]")
        self.assertEqual(filename_hit("app/.env.example"), None)
        self.assertEqual(filename_hit("app/id_ed25519.pub"), None)
        self.assertEqual(filename_hit("app/.env")["pattern"], "filename-env")
        self.assertEqual(filename_hit("keys/id_ed25519")["severity"], "critical")
        self.assertEqual(filename_hit("keys/server.pem")["pattern"], "filename-key")

    def test_parsers_reject_credential_urls(self) -> None:
        docs = parse_json_documents('[{"full_name": "example-org/a"}]\n[{"full_name": "example-org/b"}]')
        self.assertEqual(len(docs), 2)
        self.assertEqual(validate_api_url("https://api.github.com/"), "https://api.github.com")
        with self.assertRaises(GitHubError):
            validate_api_url("http://api.github.com")
        with self.assertRaises(GitHubError):
            validate_api_url("https://user:token@api.github.com")


class ModuleTests(unittest.TestCase):
    def _cfg(self, **github: object) -> dict:
        payload = {"owners": ["example-org"], "scan_authenticated_user": False}
        payload.update(github)
        return config(profile="standard", github_repos=payload)

    def test_unconfigured_skips_without_calling_github(self) -> None:
        client = ScriptedGitHub([], error="should not be called")
        report = audit(base_host(), config(profile="standard"), only="github_repos", github=client)
        self.assertTrue(all(item["status"] == "skipped" for item in report["checks"]))
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(client.calls, [])

    def test_configured_without_credentials_skips(self) -> None:
        env = os.environ.copy()
        os.environ.pop("GITHUB_TOKEN", None)
        os.environ.pop("GH_TOKEN", None)
        try:
            report = audit(base_host(), self._cfg(), only="github_repos")
        finally:
            os.environ.clear()
            os.environ.update(env)
        self.assertTrue(all(item["status"] == "skipped" for item in report["checks"]))
        self.assertIn("gh", finding(report, "github.visibility")["summary"].lower() + finding(report, "github.secrets")["summary"].lower())
        self.assertEqual(report["exit_code"], 0)

    def test_private_to_public_and_new_public_repo(self) -> None:
        host = base_host()
        repos = [
            {"full_name": "example-org/app", "visibility": "public", "default_branch": "main"},
            {"full_name": "example-org/fresh", "visibility": "public", "default_branch": "main"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp, host.hostname())
            store.put("github_visibility", {"example-org/app": {"visibility": "private"}})
            store.save()
            report = audit(
                host,
                self._cfg(),
                state=StateStore(tmp, host.hostname()),
                only="github_repos",
                github=ScriptedGitHub(repos),
            )
            again = StateStore(tmp, host.hostname())
        self.assertEqual(finding(report, "github.visibility")["status"], "fail")
        self.assertEqual(finding(report, "github.visibility")["severity"], "critical")
        self.assertIn("example-org/fresh", finding(report, "github.visibility")["details"]["new_public"])
        self.assertEqual(again.section("github_visibility")["items"]["example-org/app"]["visibility"], "public")
        self.assertEqual(report["exit_code"], 2)

    def test_new_public_repository_warns_after_baseline(self) -> None:
        host = base_host()
        first_repos = [{"full_name": "example-org/old", "visibility": "public", "default_branch": "main"}]
        second_repos = first_repos + [{"full_name": "example-org/new", "visibility": "public", "default_branch": "main"}]
        with tempfile.TemporaryDirectory() as tmp:
            first = audit(
                host,
                self._cfg(),
                state=StateStore(tmp, host.hostname()),
                only="github_repos",
                github=ScriptedGitHub(first_repos),
            )
            second = audit(
                host,
                self._cfg(),
                state=StateStore(tmp, host.hostname()),
                only="github_repos",
                github=ScriptedGitHub(second_repos),
            )
        self.assertEqual(finding(first, "github.visibility")["status"], "info")
        self.assertEqual(finding(second, "github.visibility")["status"], "warn")
        self.assertIn("example-org/new", finding(second, "github.visibility")["summary"])

    def test_secret_leak_is_redacted_and_filenames_are_flagged(self) -> None:
        token = _token("gh" + "p_", "EXAMPLEKEYMATERIAL1234567890")
        assigned = "s3cret-value-example"
        body = "NOTAREALKEYMATERIAL1234567890"
        sha = "a" * 40
        patch = "\n".join(
            [
                "+" + "-----BEGIN OPENSSH PRIVATE KEY-----",
                "+" + body,
                "+token=\"" + token + "\"",
                "+password = \"" + assigned + "\"",
            ]
        )
        files = {
            ("example-org/app", sha): [
                {"filename": "server.key", "status": "added", "patch": patch},
                {"filename": ".env", "status": "added", "patch": "PORT=8080\n"},
                {"filename": "id_ed25519", "status": "added", "patch": ""},
                {"filename": "README.md", "status": "modified", "patch": "+hello\n"},
            ]
        }
        client = ScriptedGitHub(
            [{"full_name": "example-org/app", "visibility": "private", "default_branch": "main"}],
            commits={"example-org/app": [{"sha": sha}]},
            files=files,
        )
        host = base_host()
        with tempfile.TemporaryDirectory() as tmp:
            report = audit(
                host,
                self._cfg(
                    extra_patterns=[{"id": "example-marker", "pattern": "EXAMPLE-MARKER-[0-9]{4}", "severity": "high"}]
                ),
                state=StateStore(tmp, host.hostname()),
                only="github_repos",
                github=client,
                now=NOW,
            )
            saved = (StateStore(tmp, host.hostname()).path).read_text(encoding="utf-8")
        rendered = json.dumps(report)
        self.assertEqual(finding(report, "github.secrets")["status"], "fail")
        self.assertEqual(finding(report, "github.secrets")["severity"], "critical")
        patterns = {item["pattern"] for item in finding(report, "github.secrets")["details"]["matches"]}
        self.assertIn("private-key", patterns)
        self.assertIn("github-pat", patterns)
        self.assertIn("generic-assignment", patterns)
        self.assertIn("filename-env", patterns)
        self.assertIn("filename-key", patterns)
        self.assertNotIn(token, rendered)
        self.assertNotIn(assigned, rendered)
        self.assertNotIn(body, rendered)
        self.assertNotIn(token, saved)
        self.assertNotIn(body, saved)
        self.assertIn("...[REDACTED]", rendered)
        paths = {item["path"] for item in finding(report, "github.secrets")["details"]["matches"]}
        self.assertIn(".env", paths)
        self.assertIn("id_ed25519", paths)
        self.assertNotIn("README.md", paths)

    def test_clean_commit_passes_and_stops_at_recorded_head(self) -> None:
        old = "b" * 40
        new = "c" * 40
        secret = _token("gh" + "p_", "SHOULDNOTBERESCANNED123456789")
        client = ScriptedGitHub(
            [{"full_name": "example-org/app", "visibility": "private", "default_branch": "main"}],
            commits={"example-org/app": [{"sha": new}, {"sha": old}]},
            files={
                ("example-org/app", new): [{"filename": "README.md", "status": "modified", "patch": "+docs\n"}],
                ("example-org/app", old): [{"filename": "leak.txt", "status": "added", "patch": "+" + secret + "\n"}],
            },
        )
        host = base_host()
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(tmp, host.hostname())
            store.put("github_heads", {"example-org/app": {"head": old}})
            store.put("github_visibility", {"example-org/app": {"visibility": "private"}})
            store.save()
            report = audit(
                host,
                self._cfg(),
                state=StateStore(tmp, host.hostname()),
                only="github_repos",
                github=client,
            )
        rendered = json.dumps(report)
        self.assertEqual(finding(report, "github.secrets")["status"], "pass")
        self.assertNotIn(secret, rendered)
        self.assertNotIn(("files", "example-org/app", old), [(call[0], call[1], call[2]) for call in client.calls if call[0] == "files"])

    def test_bad_extra_pattern_warns_without_a_crash(self) -> None:
        client = ScriptedGitHub(
            [{"full_name": "example-org/app", "visibility": "private", "default_branch": "main"}],
            commits={"example-org/app": []},
        )
        report = audit(base_host(), self._cfg(extra_patterns=["("]), only="github_repos", github=client)
        self.assertEqual(finding(report, "github.secrets")["status"], "warn")
        self.assertTrue(finding(report, "github.secrets")["details"]["pattern_errors"])


if __name__ == "__main__":
    unittest.main()
