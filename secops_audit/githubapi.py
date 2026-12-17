"""Read-only GitHub repository listing and commit diffs.

The audit never sends a token on the command line and never stores a
matched secret. ``gh`` is preferred when it is installed; otherwise
``GITHUB_TOKEN`` is sent only as an Authorization header to an https API.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from secops_audit.util import clip

_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_SHA = re.compile(r"^[0-9a-fA-F]{7,64}$")
_BRANCH = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
_ENV_SKIP = {".env.example", ".env.sample", ".env.template", ".env.dist"}


class GitHubError(Exception):
    def __init__(self, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.status = status


def redact(value: str) -> str:
    """Keep four characters of a match and drop the rest."""
    compact = "".join(str(value).split())
    if not compact:
        return "...[REDACTED]"
    return f"{compact[:4]}...[REDACTED]"


def _prefix(left: str, right: str) -> str:
    return left + right


def builtin_patterns() -> list[dict[str, Any]]:
    """Detection rules. Prefixes are split so the source is not itself a token."""
    specs = [
        (
            "private-key",
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
            0,
            "critical",
            "Private key block",
        ),
        (
            "github-pat",
            _prefix("gh", "p_") + r"[A-Za-z0-9]{20,}",
            0,
            "critical",
            "GitHub personal access token",
        ),
        (
            "github-oauth",
            _prefix("gh", "o_") + r"[A-Za-z0-9]{20,}",
            0,
            "critical",
            "GitHub OAuth token",
        ),
        (
            "github-fine-grained",
            _prefix("github", "_pat_") + r"[A-Za-z0-9_]{20,}",
            0,
            "critical",
            "GitHub fine-grained personal access token",
        ),
        (
            "aws-access-key",
            _prefix("AK", "IA") + r"[0-9A-Z]{16}",
            0,
            "critical",
            "AWS access key id",
        ),
        (
            "openai-anthropic",
            _prefix("sk-", r"(?:ant-|proj-)?") + r"[A-Za-z0-9_-]{20,}",
            0,
            "critical",
            "OpenAI or Anthropic API key",
        ),
        (
            "huggingface",
            _prefix("hf", "_") + r"[A-Za-z0-9]{20,}",
            0,
            "high",
            "Hugging Face token",
        ),
        (
            "slack",
            _prefix("xox", r"[baprs]-") + r"[A-Za-z0-9-]{10,}",
            0,
            "high",
            "Slack token",
        ),
        (
            "stripe",
            "(?:sk|rk)" + "_live_" + r"[A-Za-z0-9]{10,}",
            0,
            "critical",
            "Stripe live secret key",
        ),
        (
            "jwt",
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            0,
            "high",
            "JSON Web Token",
        ),
        (
            "generic-assignment",
            r"(?i)\b(?:password|passwd|secret|token|api_key|apikey|api_token)\b\s*[=:]\s*['\"]?([^\s'\"]{8,})",
            1,
            "medium",
            "Assigned password, secret, token, or api_key",
        ),
    ]
    compiled = []
    for ident, pattern, group, severity, description in specs:
        compiled.append(
            {
                "id": ident,
                "regex": re.compile(pattern),
                "group": group,
                "severity": severity,
                "description": description,
            }
        )
    return compiled


def compile_extra(items: Any) -> tuple[list[dict[str, Any]], list[str]]:
    compiled: list[dict[str, Any]] = []
    errors: list[str] = []
    if not items:
        return compiled, errors
    if not isinstance(items, list):
        return compiled, ["github_repos.extra_patterns must be a list"]
    allowed = {"info", "low", "medium", "high", "critical"}
    for index, item in enumerate(items[:100]):
        if isinstance(item, str):
            pattern = item
            ident = f"extra-{index + 1}"
            severity = "high"
            description = "Configured pattern"
        elif isinstance(item, dict):
            pattern = str(item.get("pattern") or "")
            ident = str(item.get("id") or f"extra-{index + 1}")
            severity = str(item.get("severity") or "high")
            description = str(item.get("description") or "Configured pattern")
        else:
            errors.append(f"extra-{index + 1}: pattern must be a string or object")
            continue
        if severity not in allowed:
            severity = "high"
        if not pattern:
            errors.append(f"{ident}: missing pattern")
            continue
        if len(pattern) > 500:
            errors.append(f"{ident}: pattern is longer than 500 characters")
            continue
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            errors.append(f"{ident}: {exc}")
            continue
        compiled.append(
            {
                "id": ident,
                "regex": regex,
                "group": 0,
                "severity": severity,
                "description": description,
            }
        )
    return compiled, errors


def _matched_text(match: re.Match[str], group: int) -> str:
    if group and match.lastindex and match.lastindex >= group:
        return match.group(group) or ""
    return match.group(0) or ""


def scan_text(text: str, patterns: list[dict[str, Any]], *, limit: int = 20) -> list[dict[str, Any]]:
    """Return redacted hits. The original match text is not retained."""
    if not text or not patterns:
        return []
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        sample = line[:100_000]
        for pattern in patterns:
            found = pattern["regex"].search(sample)
            if not found:
                continue
            key = (pattern["id"], line_no)
            if key in seen:
                continue
            seen.add(key)
            raw = _matched_text(found, int(pattern.get("group") or 0))
            hits.append(
                {
                    "pattern": pattern["id"],
                    "severity": pattern["severity"],
                    "description": pattern["description"],
                    "line": line_no,
                    "redacted": redact(raw),
                }
            )
            if len(hits) >= limit:
                return hits
    return hits


def redact_text(text: str, patterns: Optional[list[dict[str, Any]]] = None) -> str:
    """Replace secret-shaped substrings before an error string is stored."""
    if not text:
        return ""
    rules = patterns if patterns is not None else builtin_patterns()

    def _sub(match: re.Match[str], group: int) -> str:
        return redact(_matched_text(match, group))

    updated = str(text)
    for pattern in rules:
        group = int(pattern.get("group") or 0)
        updated = pattern["regex"].sub(lambda match, group=group: _sub(match, group), updated)
    return clip(updated, 180)


def filename_hit(path: str) -> Optional[dict[str, Any]]:
    """Flag a newly added env or key filename. ``*.pub`` and env examples are ignored."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    lowered = name.lower()
    if lowered.endswith(".pub") or lowered in _ENV_SKIP:
        return None
    if lowered == ".env" or lowered.startswith(".env."):
        return {
            "pattern": "filename-env",
            "severity": "high",
            "description": "Environment file committed",
            "line": None,
            "redacted": name,
        }
    if lowered in _KEY_NAMES or lowered.endswith(".pem") or lowered.endswith(".key"):
        return {
            "pattern": "filename-key",
            "severity": "critical",
            "description": "Private key filename committed",
            "line": None,
            "redacted": name,
        }
    return None


def safe_login(value: str) -> bool:
    return bool(_LOGIN.match(value))


def safe_full_name(value: str) -> bool:
    owner, sep, repo = value.partition("/")
    return bool(sep) and safe_login(owner) and bool(_REPO.match(repo)) and ".." not in repo


def validate_api_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise GitHubError("GitHub API URL must be https")
    if parsed.username or parsed.password:
        raise GitHubError("GitHub API URL must not contain credentials")
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def parse_json_documents(text: str) -> list[Any]:
    """Parse one JSON value or several values concatenated by ``gh api --paginate``."""
    decoder = json.JSONDecoder()
    index = 0
    length = len(text)
    found: list[Any] = []
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if index >= length:
            break
        try:
            value, end = decoder.raw_decode(text, index)
        except json.JSONDecodeError as exc:
            raise GitHubError("GitHub response was not valid JSON") from exc
        index = end
        if isinstance(value, list):
            found.extend(value)
        else:
            found.append(value)
    return found


def normalize_repo(raw: Any) -> Optional[dict[str, str]]:
    if not isinstance(raw, dict):
        return None
    full_name = str(raw.get("full_name") or "")
    if not safe_full_name(full_name):
        return None
    if raw.get("visibility"):
        visibility = str(raw.get("visibility")).lower()
    else:
        visibility = "private" if raw.get("private") else "public"
    if visibility not in {"public", "private", "internal"}:
        visibility = "private" if raw.get("private") else "public"
    branch = str(raw.get("default_branch") or "")
    if branch and not _BRANCH.match(branch):
        branch = ""
    return {"full_name": full_name, "visibility": visibility, "default_branch": branch}


def _link_next(headers: Any, api_url: str) -> Optional[str]:
    link = ""
    if headers is None:
        return None
    if isinstance(headers, dict):
        link = str(headers.get("Link") or headers.get("link") or "")
    else:
        try:
            link = headers.get("Link") or ""
        except Exception:
            link = ""
    if not link:
        return None
    for part in link.split(","):
        if 'rel="next"' not in part:
            continue
        match = re.search(r"<([^>]+)>", part)
        if not match:
            continue
        url = match.group(1)
        if not url.startswith(api_url + "/") and url.rstrip("/") != api_url:
            return None
        return url
    return None


class ScriptedGitHub:
    """In-memory GitHub responses for tests. ``commits`` are newest first."""

    def __init__(
        self,
        repos: list[dict[str, str]],
        commits: Optional[dict[str, list[dict[str, str]]]] = None,
        files: Optional[dict[tuple[str, str], list[dict[str, str]]]] = None,
        error: Optional[str] = None,
    ) -> None:
        self.repos = repos
        self.commits = commits or {}
        self.files = files or {}
        self.error = error
        self.calls: list[tuple[Any, ...]] = []
        self.source = "fixture"

    def list_repositories(self, owners: list[str], include_authenticated: bool) -> list[dict[str, str]]:
        self.calls.append(("repos", tuple(owners), include_authenticated))
        if self.error:
            raise GitHubError(self.error)
        return [dict(repo) for repo in self.repos]

    def recent_commits(
        self,
        full_name: str,
        since: str,
        stop_sha: Optional[str],
        limit: int,
    ) -> list[dict[str, str]]:
        del since
        self.calls.append(("commits", full_name, stop_sha, limit))
        rows = []
        for row in self.commits.get(full_name, []):
            if stop_sha and row.get("sha") == stop_sha:
                break
            rows.append(dict(row))
            if len(rows) >= limit:
                break
        return rows

    def commit_files(self, full_name: str, sha: str) -> list[dict[str, str]]:
        self.calls.append(("files", full_name, sha))
        return [dict(item) for item in self.files.get((full_name, sha), [])]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise GitHubError(f"GitHub API redirected ({code}); not following", status=code)


class RestClient:
    """GitHub REST via urllib. The token stays in the Authorization header."""

    def __init__(self, token: str, api_url: str = "https://api.github.com", timeout: float = 20) -> None:
        if not token or not token.strip():
            raise GitHubError("GITHUB_TOKEN is empty")
        self._token = token.strip()
        self.api_url = validate_api_url(api_url)
        self.timeout = timeout
        self.source = "api"
        self._opener = urllib.request.build_opener(_NoRedirect)

    def __repr__(self) -> str:
        return "RestClient(token=set)"

    def list_repositories(self, owners: list[str], include_authenticated: bool) -> list[dict[str, str]]:
        found: dict[str, dict[str, str]] = {}
        if include_authenticated or not owners:
            for raw in self._pages("/user/repos?per_page=100&visibility=all&affiliation=owner,organization_member"):
                repo = normalize_repo(raw)
                if repo:
                    found[repo["full_name"]] = repo
        for owner in owners:
            if not safe_login(owner):
                raise GitHubError("GitHub owner name is invalid")
            try:
                rows = self._pages(f"/orgs/{owner}/repos?per_page=100&type=all")
            except GitHubError as exc:
                if exc.status != 404:
                    raise
                rows = self._pages(f"/users/{owner}/repos?per_page=100&type=owner")
            for raw in rows:
                repo = normalize_repo(raw)
                if repo:
                    found[repo["full_name"]] = repo
        return list(found.values())

    def recent_commits(
        self,
        full_name: str,
        since: str,
        stop_sha: Optional[str],
        limit: int,
    ) -> list[dict[str, str]]:
        if not safe_full_name(full_name):
            raise GitHubError("repository name is invalid")
        path = f"/repos/{full_name}/commits?per_page=100"
        if since and not stop_sha:
            path += "&since=" + urllib.parse.quote(since, safe="")
        collected: list[dict[str, str]] = []
        for raw in self._pages(path):
            if not isinstance(raw, dict):
                continue
            sha = str(raw.get("sha") or "")
            if not _SHA.match(sha):
                continue
            if stop_sha and sha == stop_sha:
                break
            collected.append({"sha": sha})
            if len(collected) >= limit:
                break
        return collected

    def commit_files(self, full_name: str, sha: str) -> list[dict[str, str]]:
        if not safe_full_name(full_name) or not _SHA.match(sha):
            raise GitHubError("commit reference is invalid")
        payload = self._get_json(f"/repos/{full_name}/commits/{sha}")
        if not isinstance(payload, dict):
            return []
        files = []
        for item in payload.get("files") or []:
            if not isinstance(item, dict):
                continue
            filename = str(item.get("filename") or "")
            if not filename or len(filename) > 500:
                continue
            patch = item.get("patch")
            files.append(
                {
                    "filename": filename,
                    "status": str(item.get("status") or ""),
                    "patch": patch if isinstance(patch, str) else "",
                }
            )
        return files

    def _pages(self, path: str) -> list[Any]:
        items: list[Any] = []
        url: Optional[str] = self._url(path)
        pages = 0
        while url and pages < 10 and len(items) < 1000:
            payload, headers = self._open(url)
            pages += 1
            if isinstance(payload, list):
                items.extend(payload)
            elif isinstance(payload, dict):
                return [payload]
            else:
                break
            url = _link_next(headers, self.api_url)
        return items

    def _get_json(self, path: str) -> Any:
        payload, _headers = self._open(self._url(path))
        return payload

    def _url(self, path_or_url: str) -> str:
        if path_or_url.startswith("https://"):
            if not path_or_url.startswith(self.api_url + "/"):
                raise GitHubError("refusing GitHub URL outside the configured API host")
            return path_or_url
        if not path_or_url.startswith("/"):
            path_or_url = "/" + path_or_url
        return self.api_url + path_or_url

    def _open(self, url: str) -> tuple[Any, Any]:
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": "Bearer " + self._token,
                "User-Agent": "secops-audit",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            method="GET",
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read(2_000_000)
                if len(raw) >= 2_000_000:
                    raise GitHubError("GitHub response was too large")
                try:
                    payload = json.loads(raw.decode("utf-8", "replace"))
                except json.JSONDecodeError:
                    raise GitHubError("GitHub response was not valid JSON") from None
                return payload, response.headers
        except GitHubError:
            raise
        except urllib.error.HTTPError as exc:
            raise GitHubError(f"GitHub API {exc.code}", status=exc.code) from None
        except urllib.error.URLError:
            raise GitHubError("GitHub API request failed") from None
        except TimeoutError:
            raise GitHubError("GitHub API timed out") from None
        except OSError:
            raise GitHubError("GitHub API request failed") from None


class GhClient:
    """Read-only ``gh api`` client. Authentication stays inside ``gh``."""

    def __init__(self, host: Any, timeout: int = 60) -> None:
        self.host = host
        self.timeout = timeout
        self.source = "gh"

    def ping(self) -> None:
        self._json(["user"])

    def list_repositories(self, owners: list[str], include_authenticated: bool) -> list[dict[str, str]]:
        found: dict[str, dict[str, str]] = {}
        if include_authenticated or not owners:
            for raw in self._json(["user/repos?per_page=100&visibility=all&affiliation=owner,organization_member"], paginate=True):
                repo = normalize_repo(raw)
                if repo:
                    found[repo["full_name"]] = repo
        for owner in owners:
            if not safe_login(owner):
                raise GitHubError("GitHub owner name is invalid")
            try:
                rows = self._json([f"orgs/{owner}/repos?per_page=100&type=all"], paginate=True)
            except GitHubError as exc:
                if exc.status != 404:
                    raise
                rows = self._json([f"users/{owner}/repos?per_page=100&type=owner"], paginate=True)
            for raw in rows:
                repo = normalize_repo(raw)
                if repo:
                    found[repo["full_name"]] = repo
        return list(found.values())

    def recent_commits(
        self,
        full_name: str,
        since: str,
        stop_sha: Optional[str],
        limit: int,
    ) -> list[dict[str, str]]:
        if not safe_full_name(full_name):
            raise GitHubError("repository name is invalid")
        path = f"repos/{full_name}/commits?per_page=100"
        if since and not stop_sha:
            path += "&since=" + urllib.parse.quote(since, safe="")
        collected: list[dict[str, str]] = []
        for raw in self._json([path], paginate=True):
            if not isinstance(raw, dict):
                continue
            sha = str(raw.get("sha") or "")
            if not _SHA.match(sha):
                continue
            if stop_sha and sha == stop_sha:
                break
            collected.append({"sha": sha})
            if len(collected) >= limit:
                break
        return collected

    def commit_files(self, full_name: str, sha: str) -> list[dict[str, str]]:
        if not safe_full_name(full_name) or not _SHA.match(sha):
            raise GitHubError("commit reference is invalid")
        payload = self._json([f"repos/{full_name}/commits/{sha}"], paginate=False)
        if not payload or not isinstance(payload[0], dict):
            return []
        files = []
        for item in payload[0].get("files") or []:
            if not isinstance(item, dict):
                continue
            filename = str(item.get("filename") or "")
            if not filename or len(filename) > 500:
                continue
            patch = item.get("patch")
            files.append(
                {
                    "filename": filename,
                    "status": str(item.get("status") or ""),
                    "patch": patch if isinstance(patch, str) else "",
                }
            )
        return files

    def _json(self, path_parts: list[str], paginate: bool = False) -> list[Any]:
        path = path_parts[0]
        argv = ["gh", "api"]
        if paginate:
            argv.append("--paginate")
        argv.append(path)
        result = self.host.run(argv, timeout=self.timeout)
        if result.missing:
            raise GitHubError("gh not found")
        stdout = result.stdout or ""
        if result.returncode != 0 or not stdout.strip():
            status = _status_from_body(stdout)
            message = _message_from_body(stdout) or redact_text(result.stderr or "")
            raise GitHubError(f"GitHub API failed ({result.returncode}): {message}", status=status)
        if "[secops-audit truncated stdout]" in (result.stderr or ""):
            raise GitHubError("GitHub response was too large")
        try:
            return parse_json_documents(stdout)
        except GitHubError:
            raise
        except Exception:
            raise GitHubError("GitHub response was not valid JSON") from None


def _status_from_body(stdout: str) -> Optional[int]:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return None
    if isinstance(payload, dict) and str(payload.get("message", "")).lower() == "not found":
        return 404
    return None


def _message_from_body(stdout: str) -> str:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return ""
    if isinstance(payload, dict) and isinstance(payload.get("message"), str):
        return redact_text(payload["message"])
    return ""


def resolve_client(host: Any, api_url: str, timeout: float) -> tuple[Any, Optional[str]]:
    """Return a live client, or ``(None, reason)`` when GitHub is not reachable."""
    reason = None
    if host.which("gh"):
        client = GhClient(host, timeout=max(int(timeout), 1))
        try:
            client.ping()
            return client, None
        except GitHubError as exc:
            reason = redact_text(str(exc))
    token = os.environ.get("GITHUB_TOKEN") or ""
    if token.strip():
        try:
            return RestClient(token, api_url=api_url, timeout=timeout), None
        except GitHubError as exc:
            return None, redact_text(str(exc))
    if reason:
        return None, reason
    return None, "Neither gh nor GITHUB_TOKEN is available."
