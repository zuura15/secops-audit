"""Host access: the local machine, or an in-memory fixture used by tests.

Checks talk only to this interface. They never write system files. The
state directory and report output are handled outside the host object.
"""

from __future__ import annotations

import fnmatch
import glob
import os
import platform
import shutil
import socket
import stat
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional, Union

MAX_COMMAND_OUTPUT = 8_000_000


@dataclass
class CommandResult:
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""
    missing: bool = False

    @property
    def ok(self) -> bool:
        return not self.missing and self.returncode == 0


@dataclass
class FileStat:
    path: str
    mode: int
    uid: int
    gid: int
    size: int
    mtime: float
    is_symlink: bool = False
    is_dir: bool = False
    is_file: bool = False

    @property
    def mode_octal(self) -> str:
        return format(stat.S_IMODE(self.mode), "04o")

    @property
    def is_world_writable(self) -> bool:
        return bool(self.mode & 0o002)

    @property
    def is_suid(self) -> bool:
        return bool(self.mode & stat.S_ISUID)

    @property
    def is_sgid(self) -> bool:
        return bool(self.mode & stat.S_ISGID)

    @property
    def is_executable(self) -> bool:
        return bool(self.mode & 0o111)


@dataclass
class Process:
    pid: int
    uid: Optional[int]
    exe: Optional[str]
    cmdline: str
    comm: str


@dataclass
class FileInfo:
    path: str
    name: str
    mode: int
    uid: int
    gid: int
    size: int
    mtime: float
    is_symlink: bool = False

    @property
    def is_executable(self) -> bool:
        return bool(self.mode & 0o111)

    @property
    def is_suid(self) -> bool:
        return bool(self.mode & stat.S_ISUID)

    @property
    def is_sgid(self) -> bool:
        return bool(self.mode & stat.S_ISGID)

    @property
    def is_world_writable(self) -> bool:
        return bool(self.mode & 0o002)


def _norm(path: str) -> str:
    raw = path if path.startswith("/") else "/" + path
    parts: list[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/" + "/".join(parts)


def _tail_bytes(data: bytes, max_bytes: int) -> bytes:
    if len(data) <= max_bytes:
        return data
    chunk = data[-max_bytes:]
    newline = chunk.find(b"\n")
    if newline != -1 and newline + 1 < len(chunk):
        return chunk[newline + 1 :]
    return chunk


class LocalHost:
    """Read-only view of the machine this process is running on."""

    def __init__(self) -> None:
        self.env = os.environ.copy()
        self.env["LC_ALL"] = "C"
        self.env["LANG"] = "C"
        self.env["SYSTEMD_COLORS"] = "0"
        self.env["DEBIAN_FRONTEND"] = "noninteractive"

    def hostname(self) -> str:
        return socket.gethostname() or "localhost"

    def is_root(self) -> bool:
        return os.geteuid() == 0

    def describe(self) -> dict[str, Union[str, bool]]:
        uname = os.uname()
        pretty = ""
        text = self.read_text("/etc/os-release") or ""
        for line in text.splitlines():
            if line.startswith("PRETTY_NAME="):
                pretty = line.split("=", 1)[1].strip().strip('"').strip("'")
                break
        return {
            "hostname": self.hostname(),
            "kernel": uname.release,
            "os": pretty or uname.sysname,
            "arch": uname.machine,
            "is_root": self.is_root(),
            "python": platform.python_version(),
        }

    def which(self, command: str) -> Optional[str]:
        return shutil.which(command)

    def run(self, argv: list[str], timeout: int = 30) -> CommandResult:
        if not argv:
            return CommandResult(returncode=1, stderr="empty command")
        if self.which(argv[0]) is None:
            return CommandResult(missing=True, returncode=127, stderr=f"{argv[0]} not found")
        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                timeout=timeout,
                env=self.env,
                text=True,
                errors="replace",
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", "replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", "replace")
            return CommandResult(returncode=124, stdout=stdout, stderr=(stderr + "\ntimeout").strip())
        except FileNotFoundError:
            return CommandResult(missing=True, returncode=127, stderr=f"{argv[0]} not found")
        except OSError as exc:
            return CommandResult(returncode=1, stderr=str(exc))
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        if len(stdout) > MAX_COMMAND_OUTPUT:
            stdout = stdout[:MAX_COMMAND_OUTPUT]
            stderr = (stderr + "\n[secops-audit truncated stdout]").strip()
        return CommandResult(returncode=completed.returncode, stdout=stdout, stderr=stderr)

    def read_text_ex(self, path: str, max_bytes: int = 2_000_000) -> tuple[str, Optional[str]]:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return "missing", None
        except PermissionError:
            return "denied", None
        except OSError:
            return "missing", None
        if stat.S_ISDIR(st.st_mode):
            return "directory", None
        try:
            with open(path, "rb") as handle:
                data = handle.read(max_bytes)
        except PermissionError:
            return "denied", None
        except OSError:
            return "denied", None
        return "ok", data.decode("utf-8", "replace")

    def read_text(self, path: str, max_bytes: int = 2_000_000) -> Optional[str]:
        status, text = self.read_text_ex(path, max_bytes=max_bytes)
        if status == "ok":
            return text
        return None

    def read_bytes(self, path: str, max_bytes: int = 20_000_000) -> Optional[bytes]:
        try:
            with open(path, "rb") as handle:
                return handle.read(max_bytes)
        except OSError:
            return None

    def read_prefix(self, path: str, count: int = 4) -> Optional[bytes]:
        try:
            with open(path, "rb") as handle:
                return handle.read(count)
        except OSError:
            return None

    def read_tail(self, path: str, max_bytes: int) -> Optional[str]:
        try:
            size = os.path.getsize(path)
        except OSError:
            return None
        try:
            with open(path, "rb") as handle:
                if size > max_bytes:
                    handle.seek(max(0, size - max_bytes))
                    data = handle.read(max_bytes)
                    newline = data.find(b"\n")
                    if newline != -1 and newline + 1 < len(data):
                        data = data[newline + 1 :]
                else:
                    data = handle.read()
        except OSError:
            return None
        return data.decode("utf-8", "replace")

    def exists(self, path: str) -> bool:
        return os.path.lexists(path)

    def is_file(self, path: str) -> bool:
        try:
            return stat.S_ISREG(os.lstat(path).st_mode)
        except OSError:
            return False

    def is_dir(self, path: str) -> bool:
        try:
            return stat.S_ISDIR(os.lstat(path).st_mode)
        except OSError:
            return False

    def readlink(self, path: str) -> Optional[str]:
        try:
            return os.readlink(path)
        except OSError:
            return None

    def file_stat(self, path: str) -> Optional[FileStat]:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        mode = stat.S_IMODE(st.st_mode)
        return FileStat(
            path=path,
            mode=mode,
            uid=st.st_uid,
            gid=st.st_gid,
            size=st.st_size,
            mtime=st.st_mtime,
            is_symlink=stat.S_ISLNK(st.st_mode),
            is_dir=stat.S_ISDIR(st.st_mode),
            is_file=stat.S_ISREG(st.st_mode),
        )

    def list_dir(self, path: str) -> Optional[list[str]]:
        try:
            return sorted(os.listdir(path))
        except OSError:
            return None

    def glob(self, pattern: str) -> list[str]:
        return sorted(glob.glob(pattern))

    def walk(self, root: str, max_files: int = 5000, max_depth: int = 8) -> list[FileInfo]:
        found: list[FileInfo] = []
        if not os.path.isdir(root):
            return found
        base = os.path.abspath(root).rstrip("/")
        base_depth = base.count("/")
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            depth = os.path.abspath(dirpath).rstrip("/").count("/") - base_depth
            if depth >= max_depth:
                dirnames[:] = []
            kept: list[str] = []
            for dirname in dirnames:
                full = os.path.join(dirpath, dirname)
                try:
                    if stat.S_ISLNK(os.lstat(full).st_mode):
                        continue
                except OSError:
                    continue
                kept.append(dirname)
            dirnames[:] = kept
            for name in filenames:
                path = os.path.join(dirpath, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                    continue
                found.append(
                    FileInfo(
                        path=path,
                        name=name,
                        mode=stat.S_IMODE(st.st_mode),
                        uid=st.st_uid,
                        gid=st.st_gid,
                        size=st.st_size,
                        mtime=st.st_mtime,
                        is_symlink=stat.S_ISLNK(st.st_mode),
                    )
                )
                if len(found) >= max_files:
                    return found
        return found

    def disk_usage(self, path: str) -> Optional[dict[str, float]]:
        if not os.path.exists(path):
            return None
        try:
            usage = shutil.disk_usage(path)
            vfs = os.statvfs(path)
        except OSError:
            return None
        total = float(usage.total)
        used = float(usage.used)
        inode_total = float(vfs.f_files or 0)
        inode_free = float(vfs.f_ffree or 0)
        inode_used = max(0.0, inode_total - inode_free)
        return {
            "path": path,
            "total": total,
            "used": used,
            "free": float(usage.free),
            "used_pct": (used / total * 100.0) if total else 0.0,
            "inode_total": inode_total,
            "inode_used": inode_used,
            "inode_used_pct": (inode_used / inode_total * 100.0) if inode_total else 0.0,
        }

    def memory(self) -> Optional[dict[str, int]]:
        text = self.read_text("/proc/meminfo")
        if not text:
            return None
        values: dict[str, int] = {}
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, raw = line.split(":", 1)
            number = raw.strip().split()
            if not number or not number[0].isdigit():
                continue
            values[key] = int(number[0])
        if "MemTotal" not in values:
            return None
        return values

    def iter_processes(self) -> list[Process]:
        found: list[Process] = []
        try:
            entries = os.listdir("/proc")
        except OSError:
            return found
        for entry in entries:
            if not entry.isdigit():
                continue
            base = f"/proc/{entry}"
            exe: Optional[str]
            try:
                exe = os.readlink(f"{base}/exe")
            except OSError:
                exe = None
            cmdline = ""
            try:
                with open(f"{base}/cmdline", "rb") as handle:
                    raw = handle.read(8000)
                cmdline = raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            except OSError:
                cmdline = ""
            comm = ""
            try:
                with open(f"{base}/comm", "r", encoding="utf-8", errors="replace") as handle:
                    comm = handle.read().strip()
            except OSError:
                comm = ""
            uid: Optional[int]
            try:
                uid = os.stat(base).st_uid
            except OSError:
                uid = None
            found.append(Process(pid=int(entry), uid=uid, exe=exe, cmdline=cmdline, comm=comm))
        return found


CommandHandler = Union[CommandResult, Callable[[list[str]], CommandResult]]


class MemoryHost:
    """In-memory host for tests and offline fixtures. It never touches the real system."""

    def __init__(self, hostname: str = "host.example.com", root: bool = False) -> None:
        self._hostname = hostname
        self._root = root
        self.files: dict[str, bytes] = {}
        self.meta: dict[str, dict[str, Union[int, float]]] = {}
        self.dirs: set[str] = {"/"}
        self.denied: set[str] = set()
        self.symlinks: dict[str, str] = {}
        self.commands: dict[tuple[str, ...], CommandHandler] = {}
        self._which: dict[str, Optional[str]] = {}
        self.processes: list[Process] = []
        self.disks: dict[str, dict[str, float]] = {
            "/": {
                "path": "/",
                "total": 100 * 1024**3,
                "used": 10 * 1024**3,
                "free": 90 * 1024**3,
                "used_pct": 10.0,
                "inode_total": 1000.0,
                "inode_used": 100.0,
                "inode_used_pct": 10.0,
            }
        }
        self.meminfo: Optional[dict[str, int]] = {"MemTotal": 8_000_000, "MemAvailable": 4_000_000}
        self.identity = {
            "kernel": "6.8.0-example",
            "os": "Example Linux",
            "arch": "x86_64",
            "python": platform.python_version(),
        }

    def provide(self, command: str, path: Optional[str] = "/usr/bin/dummy") -> None:
        self._which[command] = path

    def add_command(self, argv: list[str], result: CommandHandler) -> None:
        self.commands[tuple(argv)] = result
        self.provide(argv[0])

    def add_file(
        self,
        path: str,
        content: Union[str, bytes],
        mode: int = 0o644,
        uid: int = 0,
        gid: int = 0,
        mtime: float = 1_700_000_000,
    ) -> None:
        normalized = _norm(path)
        data = content.encode("utf-8") if isinstance(content, str) else content
        self.files[normalized] = data
        self.meta[normalized] = {
            "mode": mode,
            "uid": uid,
            "gid": gid,
            "mtime": mtime,
            "size": len(data),
        }
        parent = normalized
        while True:
            parent = parent.rsplit("/", 1)[0] or "/"
            self.dirs.add(parent)
            if parent == "/":
                break

    def add_dir(self, path: str, mode: int = 0o755) -> None:
        normalized = _norm(path)
        self.dirs.add(normalized)
        self.meta.setdefault(
            normalized,
            {"mode": mode, "uid": 0, "gid": 0, "mtime": 1_700_000_000, "size": 0},
        )
        parent = normalized
        while parent != "/":
            parent = parent.rsplit("/", 1)[0] or "/"
            self.dirs.add(parent)

    def deny(self, path: str) -> None:
        self.denied.add(_norm(path))

    def add_symlink(self, path: str, target: str) -> None:
        self.symlinks[_norm(path)] = target

    def hostname(self) -> str:
        return self._hostname

    def is_root(self) -> bool:
        return self._root

    def describe(self) -> dict[str, Union[str, bool]]:
        payload: dict[str, Union[str, bool]] = {
            "hostname": self._hostname,
            "is_root": self._root,
        }
        payload.update(self.identity)
        return payload

    def which(self, command: str) -> Optional[str]:
        return self._which.get(command)

    def run(self, argv: list[str], timeout: int = 30) -> CommandResult:
        del timeout
        if not argv:
            return CommandResult(returncode=1, stderr="empty command")
        if self.which(argv[0]) is None:
            return CommandResult(missing=True, returncode=127, stderr=f"{argv[0]} not found")
        handler = self.commands.get(tuple(argv))
        if handler is None:
            return CommandResult(returncode=127, stderr=f"no fake output for {argv}")
        if callable(handler):
            return handler(argv)
        return handler

    def _status(self, path: str) -> str:
        normalized = _norm(path)
        if normalized in self.symlinks:
            return "ok"
        if normalized not in self.files and normalized not in self.dirs and normalized not in self.meta:
            # A file may exist only as a child prefix.
            prefix = normalized.rstrip("/") + "/"
            if any(item.startswith(prefix) for item in self.files) or any(
                item.startswith(prefix) for item in self.dirs
            ):
                return "directory" if normalized in self.denied else "directory"
            return "missing"
        if normalized in self.denied:
            return "denied"
        if normalized in self.files:
            return "ok"
        return "directory"

    def read_text_ex(self, path: str, max_bytes: int = 2_000_000) -> tuple[str, Optional[str]]:
        normalized = _norm(path)
        if normalized in self.symlinks and normalized not in self.files:
            return "missing", None
        if normalized in self.denied:
            return "denied", None
        if normalized not in self.files:
            if self.is_dir(normalized):
                return "directory", None
            return "missing", None
        return "ok", self.files[normalized][:max_bytes].decode("utf-8", "replace")

    def read_text(self, path: str, max_bytes: int = 2_000_000) -> Optional[str]:
        status, text = self.read_text_ex(path, max_bytes=max_bytes)
        if status == "ok":
            return text
        return None

    def read_bytes(self, path: str, max_bytes: int = 20_000_000) -> Optional[bytes]:
        normalized = _norm(path)
        if normalized in self.denied or normalized not in self.files:
            return None
        return self.files[normalized][:max_bytes]

    def read_prefix(self, path: str, count: int = 4) -> Optional[bytes]:
        normalized = _norm(path)
        if normalized in self.denied or normalized not in self.files:
            return None
        return self.files[normalized][:count]

    def read_tail(self, path: str, max_bytes: int) -> Optional[str]:
        normalized = _norm(path)
        if normalized in self.denied or normalized not in self.files:
            return None
        return _tail_bytes(self.files[normalized], max_bytes).decode("utf-8", "replace")

    def exists(self, path: str) -> bool:
        normalized = _norm(path)
        if normalized in self.files or normalized in self.dirs or normalized in self.symlinks or normalized in self.meta:
            return True
        prefix = normalized.rstrip("/") + "/"
        return any(item.startswith(prefix) for item in self.files) or any(
            item.startswith(prefix) for item in self.dirs
        )

    def is_file(self, path: str) -> bool:
        return _norm(path) in self.files

    def is_dir(self, path: str) -> bool:
        normalized = _norm(path)
        if normalized in self.files:
            return False
        if normalized in self.dirs:
            return True
        prefix = normalized.rstrip("/") + "/"
        return any(item.startswith(prefix) for item in self.files)

    def readlink(self, path: str) -> Optional[str]:
        return self.symlinks.get(_norm(path))

    def file_stat(self, path: str) -> Optional[FileStat]:
        normalized = _norm(path)
        if normalized in self.denied and normalized not in self.meta and normalized not in self.files:
            return None
        if normalized in self.symlinks and normalized not in self.files:
            return FileStat(
                path=normalized,
                mode=0o777,
                uid=0,
                gid=0,
                size=0,
                mtime=0,
                is_symlink=True,
            )
        info = self.meta.get(normalized)
        if info is None and normalized not in self.files and not self.is_dir(normalized):
            return None
        info = info or {"mode": 0o755 if self.is_dir(normalized) else 0o644, "uid": 0, "gid": 0, "mtime": 0, "size": 0}
        return FileStat(
            path=normalized,
            mode=int(info["mode"]),
            uid=int(info["uid"]),
            gid=int(info["gid"]),
            size=int(info.get("size", 0)),
            mtime=float(info["mtime"]),
            is_symlink=normalized in self.symlinks,
            is_dir=self.is_dir(normalized),
            is_file=normalized in self.files,
        )

    def list_dir(self, path: str) -> Optional[list[str]]:
        normalized = _norm(path)
        if normalized in self.denied or normalized in self.files:
            return None
        if not self.is_dir(normalized) and normalized not in self.dirs:
            return None
        prefix = "/" if normalized == "/" else normalized + "/"
        children: set[str] = set()
        pools = list(self.files) + list(self.dirs) + list(self.symlinks)
        for item in pools:
            if item == normalized:
                continue
            if normalized == "/":
                rest = item[1:]
            elif item.startswith(prefix):
                rest = item[len(prefix) :]
            else:
                continue
            if not rest:
                continue
            children.add(rest.split("/", 1)[0])
        return sorted(children)

    def glob(self, pattern: str) -> list[str]:
        matches = [item for item in list(self.files) + list(self.dirs) if fnmatch.fnmatch(item, pattern)]
        return sorted(set(matches))

    def walk(self, root: str, max_files: int = 5000, max_depth: int = 8) -> list[FileInfo]:
        normalized = _norm(root)
        if not self.is_dir(normalized) and normalized not in self.files:
            return []
        prefix = "/" if normalized == "/" else normalized.rstrip("/") + "/"
        found: list[FileInfo] = []
        for path, data in sorted(self.files.items()):
            if path != normalized and not path.startswith(prefix):
                continue
            relative = path[len(prefix) :] if path.startswith(prefix) else ""
            depth = 0 if path == normalized else relative.count("/")
            if depth > max_depth:
                continue
            info = self.meta.get(path, {})
            found.append(
                FileInfo(
                    path=path,
                    name=path.rsplit("/", 1)[-1],
                    mode=int(info.get("mode", 0o644)),
                    uid=int(info.get("uid", 0)),
                    gid=int(info.get("gid", 0)),
                    size=len(data),
                    mtime=float(info.get("mtime", 0)),
                    is_symlink=path in self.symlinks,
                )
            )
            if len(found) >= max_files:
                break
        return found

    def disk_usage(self, path: str) -> Optional[dict[str, float]]:
        normalized = _norm(path)
        if normalized in self.disks:
            return dict(self.disks[normalized])
        if self.exists(normalized) or normalized == "/":
            return dict(self.disks.get("/", {})) or None
        return None

    def memory(self) -> Optional[dict[str, int]]:
        if self.meminfo is None:
            return None
        return dict(self.meminfo)

    def iter_processes(self) -> list[Process]:
        return list(self.processes)
