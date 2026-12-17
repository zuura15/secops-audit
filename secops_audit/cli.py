"""Command-line entry point for secops-audit."""

from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from secops_audit import __version__
from secops_audit.checks.registry import all_modules, iter_specs
from secops_audit.config import load_inventory, normalize_target, resolve_config, targets_from_config
from secops_audit.errors import UsageError
from secops_audit.host import LocalHost
from secops_audit.models import PROFILES
from secops_audit.remote import build_bundle, remote_shell, ssh_argv, ssh_available
from secops_audit.report import build_inventory, build_report, render
from secops_audit.runner import run_audit
from secops_audit.state import StateStore
from secops_audit.checks.threat import prepare_feed
from secops_audit.util import clip, isoformat, utcnow

EMBEDDED_CONFIG: Optional[dict[str, Any]] = None
EMBEDDED_INTEL: Any = None


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(3, f"error: {message}\n")


def build_parser() -> Parser:
    parser = Parser(
        prog="secops-audit",
        description="Read-only daily Linux security operations audit.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Exit codes: 0 pass/info, 1 warn/medium, 2 fail/high/critical, 3 usage or runtime error.\n"
            "The audit never changes system files. It writes only to --state-dir and --output."
        ),
    )
    parser.add_argument("--config", help="JSON or TOML config file")
    parser.add_argument("--profile", choices=PROFILES, help="quick, standard, or deep")
    parser.add_argument("--only", help="Comma-separated modules to run")
    parser.add_argument("--skip", help="Comma-separated modules to skip")
    parser.add_argument("--state-dir", help="Directory for day-over-day baselines. Never implied.")
    parser.add_argument("--threat-intel", help="JSON file of indicators to match")
    parser.add_argument("--format", choices=("json", "markdown", "text"), help="Report format")
    parser.add_argument("--output", help="Write the report to this path instead of stdout")
    parser.add_argument("--target", help="Run on user@host over SSH")
    parser.add_argument("--ssh-key", help="SSH private key for --target or inventory hosts")
    parser.add_argument("--ssh-port", type=int, help="SSH port for --target")
    parser.add_argument("--ssh-jump", help="SSH jump host for --target")
    parser.add_argument("--ssh-timeout", type=int, default=20, help="SSH connect timeout in seconds")
    parser.add_argument(
        "--ssh-strict-host-key",
        default="accept-new",
        choices=("yes", "accept-new", "no"),
        help="StrictHostKeyChecking value (default: accept-new)",
    )
    parser.add_argument("--sudo", action="store_true", help="Run the remote audit with sudo -n")
    parser.add_argument("--inventory", help="JSON inventory of SSH targets")
    parser.add_argument("--timeout", type=int, default=300, help="Remote audit timeout in seconds")
    parser.add_argument("--list-checks", action="store_true", help="Print modules and checks, then exit")
    parser.add_argument("--verbose", action="store_true", help="Include tracebacks and write path notices")
    parser.add_argument("--version", action="version", version=f"secops-audit {__version__}")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code in (0, None):
            return 0
        return int(code) if isinstance(code, int) else 3
    try:
        return _run(args)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        if args.verbose:
            import traceback

            traceback.print_exc()
        return 3


def _run(args: argparse.Namespace) -> int:
    if args.list_checks:
        _print_checks(args.format or "text")
        return 0
    if args.ssh_port is not None and not 1 <= args.ssh_port <= 65535:
        raise UsageError("SSH port is out of range")
    if args.timeout < 1 or args.ssh_timeout < 1:
        raise UsageError("timeouts must be positive")
    bundled = os.environ.get("SECOPS_AUDIT_BUNDLED") == "1"
    if bundled and (args.target or args.inventory):
        raise UsageError("remote execution cannot be nested")
    config = resolve_config(
        config_path=args.config,
        embedded=None if args.config else EMBEDDED_CONFIG,
        profile=args.profile,
        output_format=args.format,
        state_dir=args.state_dir,
        threat_intel=args.threat_intel,
    )
    feed, feed_error, raw_feed = _load_feed(args, config)
    if feed_error:
        raise UsageError(feed_error)
    targets = [] if bundled else _targets(args, config)
    if targets:
        report = _run_targets(args, config, targets, raw_feed)
    else:
        report = _run_local(args, config, feed)
    _emit(report, config.get("format") or "text", args.output, args.verbose)
    return int(report.get("exit_code") or 0)


def _print_checks(fmt: str) -> None:
    modules = all_modules()
    if fmt == "json":
        payload = {
            "schema_version": "1.0.0",
            "modules": [{"name": module.name, "description": module.description} for module in modules],
            "checks": [spec.to_dict() for spec in iter_specs()],
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return
    print(f"{'module':<22} {'check':<32} {'profile':<10} {'root':<5} description")
    for spec in iter_specs():
        root = "yes" if spec.root_recommended else "no"
        print(f"{spec.module:<22} {spec.id:<32} {spec.min_profile:<10} {root:<5} {spec.description}")


def _load_feed(args: argparse.Namespace, config: dict[str, Any]) -> tuple[Optional[dict[str, Any]], Optional[str], Any]:
    explicit = args.threat_intel or None
    if explicit:
        return _read_feed_file(explicit)
    if EMBEDDED_INTEL is not None:
        try:
            return prepare_feed(EMBEDDED_INTEL), None, EMBEDDED_INTEL
        except ValueError as exc:
            return None, str(exc), None
    path = config.get("threat_intel")
    if path:
        return _read_feed_file(str(path))
    return None, None, None


def _read_feed_file(path: str) -> tuple[Optional[dict[str, Any]], Optional[str], Any]:
    file_path = Path(path)
    if not file_path.is_file():
        return None, f"threat intel file not found: {path}", None
    try:
        payload = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, f"threat intel JSON is invalid: {exc}", None
    except OSError as exc:
        return None, f"threat intel file could not be read: {exc}", None
    try:
        return prepare_feed(payload), None, payload
    except ValueError as exc:
        return None, str(exc), None


def _targets(args: argparse.Namespace, config: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if args.target:
        found.append(
            normalize_target(
                {
                    "target": args.target,
                    "port": args.ssh_port or 22,
                    "key": args.ssh_key,
                    "jump": args.ssh_jump,
                    "sudo": args.sudo,
                    "profile": args.profile,
                }
            )
        )
    if args.inventory:
        found.extend(load_inventory(args.inventory))
    found.extend(targets_from_config(config))
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for target in found:
        if not target.get("key") and args.ssh_key:
            target = dict(target)
            target["key"] = args.ssh_key
        if not target.get("jump") and args.ssh_jump:
            target = dict(target)
            target["jump"] = args.ssh_jump
        if args.sudo:
            target = dict(target)
            target["sudo"] = True
        key = (target["target"], int(target["port"]))
        if key in seen:
            continue
        seen.add(key)
        unique.append(target)
    return unique


def _run_local(args: argparse.Namespace, config: dict[str, Any], feed: Optional[dict[str, Any]]) -> dict[str, Any]:
    host = LocalHost()
    state = None
    if config.get("state_dir"):
        state = StateStore(str(config["state_dir"]), host.hostname())
    return run_audit(
        host,
        config,
        state=state,
        threat_feed=feed,
        threat_error=None,
        verbose=args.verbose,
        only=args.only,
        skip=args.skip,
    )


def _run_targets(
    args: argparse.Namespace,
    config: dict[str, Any],
    targets: list[dict[str, Any]],
    raw_feed: Any,
) -> dict[str, Any]:
    if not ssh_available():
        raise UsageError("ssh client not found")
    moment = utcnow()
    reports = []
    for target in targets:
        reports.append(_one_target(args, config, target, raw_feed, moment))
    return build_inventory(reports, moment)


def _one_target(args: argparse.Namespace, config: dict[str, Any], target: dict[str, Any], feed: Optional[dict[str, Any]], moment: Any) -> dict[str, Any]:
    profile = target.get("profile") or config.get("profile") or "standard"
    remote_config = copy.deepcopy(config)
    remote_config["profile"] = profile
    remote_config["threat_intel"] = None
    remote_config["targets"] = []
    if config.get("state_dir"):
        remote_config["state_dir"] = config["state_dir"]
    audit_args = ["--format", "json", "--profile", profile]
    if args.only:
        audit_args.extend(["--only", args.only])
    if args.skip:
        audit_args.extend(["--skip", args.skip])
    if config.get("state_dir"):
        audit_args.extend(["--state-dir", str(config["state_dir"])])
    if args.verbose:
        audit_args.append("--verbose")
    bundle = build_bundle(remote_config, feed if isinstance(feed, dict) else None)
    command = remote_shell(audit_args, sudo=bool(target.get("sudo")))
    argv = ssh_argv(
        target=target["target"],
        port=int(target["port"]),
        key=target.get("key"),
        jump=target.get("jump"),
        strict=args.ssh_strict_host_key,
        connect_timeout=args.ssh_timeout,
        remote_command=command,
    )
    try:
        completed = subprocess.run(
            argv,
            input=bundle.encode("utf-8"),
            capture_output=True,
            timeout=args.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _runtime_report(target, profile, moment, "remote audit timed out")
    stdout = completed.stdout.decode("utf-8", "replace")
    stderr = completed.stderr.decode("utf-8", "replace")
    try:
        report = json.loads(stdout) if stdout.strip() else None
    except json.JSONDecodeError:
        report = None
    if not isinstance(report, dict):
        detail = clip(stderr or stdout or f"ssh exit {completed.returncode}", 500)
        return _runtime_report(target, profile, moment, f"remote audit did not return JSON: {detail}")
    report["target"] = target["target"]
    report["target_name"] = target.get("name")
    return report


def _runtime_report(target: dict[str, Any], profile: str, moment: Any, message: str) -> dict[str, Any]:
    report = build_report(
        [],
        {"hostname": target["target"], "os": "", "kernel": "", "arch": "", "is_root": False, "python": ""},
        moment,
        profile,
    )
    report["target"] = target["target"]
    report["target_name"] = target.get("name")
    report["runtime_error"] = True
    report["exit_code"] = 3
    report["error"] = message
    report["summary"]["overall"] = "error"
    report["summary"]["exit_code"] = 3
    report["timestamp"] = isoformat(moment)
    return report


def _emit(report: dict[str, Any], fmt: str, output: Optional[str], verbose: bool) -> None:
    rendered = render(report, fmt)
    if not output:
        sys.stdout.write(rendered)
        return
    path = Path(output)
    parent = path.parent
    if parent and not parent.exists():
        raise UsageError(f"output directory does not exist: {parent}")
    path.write_text(rendered, encoding="utf-8")
    if verbose:
        print(f"wrote {path}", file=sys.stderr)
