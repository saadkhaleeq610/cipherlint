"""Project ingestion: local folders, single files and public GitHub repositories."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

SUPPORTED_EXTENSIONS = (".cpp", ".cc", ".cxx", ".h", ".hpp")
HEADER_EXTENSIONS = (".h", ".hpp")
SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "cipherlint_out"}

_GITHUB = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)"
    r"(?:\.git)?(?:/tree/(?P<branch>[^/]+)(?:/(?P<sub>.*?))?)?/?$")
_SSH_GITHUB = re.compile(r"^git@github\.com:(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+?)(?:\.git)?$")


class IngestError(Exception):
    """Raised for invalid paths, inaccessible repositories, missing git, ..."""


@dataclass
class Workspace:
    root: Path                  # directory that is scanned
    display: str                # what the user passed
    files: list[Path] = field(default_factory=list)
    is_clone: bool = False
    temp_dir: Path | None = None
    url: str = ""
    branch: str = ""
    single_file: bool = False

    def rel(self, p: Path) -> str:
        try:
            return p.resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return p.name

    def cleanup(self) -> None:
        if self.temp_dir and self.temp_dir.exists():
            _rmtree(self.temp_dir)


def _rmtree(path: Path) -> None:
    def onerror(func, p, _exc):  # git pack files are read-only on Windows
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=onerror)


def looks_like_url(target: str) -> bool:
    t = target.strip().lower()
    return t.startswith(("http://", "https://", "git@", "www.", "github.com/"))


def parse_github_url(target: str) -> tuple[str, str | None, str | None] | None:
    """Return (clone_url, branch, subdir) for a GitHub URL, else None."""
    t = target.strip()
    m = _GITHUB.match(t)
    if m:
        url = f"https://github.com/{m.group('owner')}/{m.group('repo')}.git"
        return url, m.group("branch"), m.group("sub") or None
    m = _SSH_GITHUB.match(t)
    if m:
        return f"https://github.com/{m.group('owner')}/{m.group('repo')}.git", None, None
    return None


def clone_repository(url: str, branch: str | None, dest: Path, timeout: int = 300) -> None:
    git = shutil.which("git")
    if git:
        cmd = [git, "clone", "--depth", "1", "--quiet"]
        if branch:
            cmd += ["--branch", branch]
        cmd += [url, str(dest)]
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env,
                                  errors="replace")
        except subprocess.TimeoutExpired:
            raise IngestError(f"cloning {url} timed out after {timeout}s") from None
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            low = err.lower()
            if "could not resolve host" in low or "unable to access" in low and "resolve" in low:
                raise IngestError(f"network failure while cloning {url}: {err.splitlines()[-1]}")
            # Check the branch first: git's branch message also contains "not found".
            if "remote branch" in low and "not found" in low:
                raise IngestError(f"branch '{branch}' not found in {url}")
            if "not found" in low or "could not read username" in low or "authentication" in low:
                raise IngestError(f"repository {url} not found or not public")
            raise IngestError(f"git clone failed: {err.splitlines()[-1] if err else 'unknown error'}")
        return
    try:
        import git as gitpython  # type: ignore
    except ImportError:
        raise IngestError("Git is not installed (and GitPython is not available); "
                          "install git to scan GitHub repositories") from None
    try:
        kwargs = {"depth": 1}
        if branch:
            kwargs["branch"] = branch
        gitpython.Repo.clone_from(url, str(dest), **kwargs)
    except Exception as exc:  # pragma: no cover - depends on network
        raise IngestError(f"git clone failed: {exc}") from None


def _inside(path: Path, real_root: Path) -> bool:
    """True if the real location of path (all links and junctions resolved) is inside real_root."""
    try:
        return path.resolve().is_relative_to(real_root)
    except OSError:
        return False


def discover(root: Path, excludes: list[str] | None = None) -> list[Path]:
    """Recursively find supported C/C++ source and header files."""
    excludes = excludes or []
    found: list[Path] = []
    real_root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        # Do not walk into a folder whose real location is outside the project
        # (a symlinked folder, or a Windows junction, which os.walk does follow).
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and _inside(Path(dirpath) / d, real_root) and not any(
                                 fnmatch(f"{rel_dir}/{d}".lstrip("./"), pat) or fnmatch(d, pat)
                                 for pat in excludes))
        for fn in sorted(filenames):
            if not fn.lower().endswith(SUPPORTED_EXTENSIONS):
                continue
            full = Path(dirpath) / fn
            # A symlink can point outside the project (e.g. to a private file).
            # Skip it; a real file inside the project is still scanned directly.
            if full.is_symlink() or not _inside(full, real_root):
                continue
            rel = f"{rel_dir}/{fn}".lstrip("./") if rel_dir != "." else fn
            if any(fnmatch(rel, pat) or fnmatch(fn, pat) for pat in excludes):
                continue
            found.append(full)
    return found


def prepare(target: str, branch: str | None = None, excludes: list[str] | None = None) -> Workspace:
    """Resolve the scan target into a workspace with a discovered file list."""
    target = target.strip()
    if looks_like_url(target):
        parsed = parse_github_url(target)
        if parsed is None:
            raise IngestError(f"'{target}' is not a valid public GitHub repository URL "
                              "(expected https://github.com/<owner>/<repo>)")
        url, url_branch, sub = parsed
        tmp = Path(tempfile.mkdtemp(prefix="cipherlint_"))
        dest = tmp / "repo"
        try:
            clone_repository(url, branch or url_branch, dest)
        except IngestError:
            _rmtree(tmp)
            raise
        root = dest / sub if sub else dest
        if not root.is_dir():
            _rmtree(tmp)
            raise IngestError(f"path '{sub}' does not exist in {url}")
        ws = Workspace(root=root, display=target, is_clone=True, temp_dir=tmp, url=url,
                       branch=branch or url_branch or "")
        ws.files = discover(root, excludes)
        return ws

    p = Path(target).expanduser()
    if not p.exists():
        raise IngestError(f"path '{target}' does not exist")
    if p.is_file():
        if not p.name.lower().endswith(SUPPORTED_EXTENSIONS):
            raise IngestError(f"'{target}' is not a supported C/C++ file "
                              f"({', '.join(SUPPORTED_EXTENSIONS)})")
        ws = Workspace(root=p.resolve().parent, display=target, single_file=True)
        ws.files = [p.resolve()]
        return ws
    if not os.access(p, os.R_OK):
        raise IngestError(f"directory '{target}' is not readable")
    ws = Workspace(root=p.resolve(), display=target)
    ws.files = discover(ws.root, excludes)
    return ws


def write_manifest(ws: Workspace, ir_dir: Path) -> tuple[Path, dict[Path, Path]]:
    """Write the scan manifest (file queue) consumed by the C++ front-end."""
    ir_dir.mkdir(parents=True, exist_ok=True)
    mapping: dict[Path, Path] = {}
    lines = []
    for f in ws.files:
        rel = ws.rel(f)
        out = ir_dir / (re.sub(r"[^A-Za-z0-9_.-]", "_", rel.replace("/", "__")) + ".json")
        mapping[f] = out
        lines.append(f"{f}\t{out}")
    manifest = ir_dir / "scan_manifest.tsv"
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest, mapping
