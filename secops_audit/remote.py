"""Agentless SSH execution of a self-contained copy of this package."""

from __future__ import annotations

import shlex
import shutil
from pathlib import Path
from typing import Any, Optional

from secops_audit.errors import UsageError

_BOOTSTRAP = """
SOURCES = _PAYLOAD["sources"]
os.environ["SECOPS_AUDIT_BUNDLED"] = "1"

class _Loader(importlib.abc.Loader):
    def create_module(self, spec):
        return None

    def exec_module(self, module):
        name = module.__name__
        module.__file__ = "<bundled:" + name + ">"
        code = compile(SOURCES[name], module.__file__, "exec")
        exec(code, module.__dict__)

class _Finder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname not in SOURCES:
            return None
        is_package = any(name.startswith(fullname + ".") for name in SOURCES)
        return importlib.util.spec_from_loader(fullname, _Loader(), is_package=is_package)

sys.meta_path.insert(0, _Finder())
import secops_audit.cli as _cli
_cli.EMBEDDED_CONFIG = _PAYLOAD["config"]
_cli.EMBEDDED_INTEL = _PAYLOAD["intel"]
raise SystemExit(_cli.main())
"""


def package_sources() -> dict[str, str]:
    root = Path(__file__).resolve().parent
    sources: dict[str, str] = {}
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root.parent)
        module = ".".join(relative.with_suffix("").parts)
        if module.endswith(".__init__"):
            module = module[: -len(".__init__")]
        sources[module] = path.read_text(encoding="utf-8")
    if "secops_audit" not in sources:
        raise UsageError("could not bundle secops_audit")
    return sources


def build_bundle(config: Optional[dict[str, Any]], threat_intel: Optional[dict[str, Any]]) -> str:
    payload = {"sources": package_sources(), "config": config, "intel": threat_intel}
    return "import importlib.abc, importlib.util, os, sys\n" + f"_PAYLOAD = {payload!r}\n" + _BOOTSTRAP


def ssh_argv(
    *,
    target: str,
    port: int,
    key: Optional[str],
    jump: Optional[str],
    strict: str,
    connect_timeout: int,
    remote_command: str,
) -> list[str]:
    if strict not in {"yes", "accept-new", "no"}:
        raise UsageError("ssh strict host key mode must be yes, accept-new, or no")
    if any(char.isspace() for char in target) or not target:
        raise UsageError("SSH target is invalid")
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={int(connect_timeout)}",
        "-o",
        f"StrictHostKeyChecking={strict}",
        "-p",
        str(int(port)),
    ]
    if key:
        command.extend(["-i", str(key)])
    if jump:
        if any(char.isspace() for char in str(jump)):
            raise UsageError("SSH jump host is invalid")
        command.extend(["-J", str(jump)])
    command.append(target)
    command.append(remote_command)
    return command


def remote_shell(audit_args: list[str], sudo: bool) -> str:
    quoted = " ".join(shlex.quote(arg) for arg in audit_args)
    choose_python = "if command -v python3 >/dev/null 2>&1; then PY=python3; else PY=python; fi"
    if not sudo:
        return f"{choose_python}; exec \"$PY\" - {quoted}"
    return (
        f"{choose_python}; tmp=$(mktemp) && cat > \"$tmp\" && "
        f"sudo -n \"$PY\" \"$tmp\" {quoted}; rc=$?; rm -f \"$tmp\"; exit $rc"
    )


def ssh_available() -> bool:
    return shutil.which("ssh") is not None
