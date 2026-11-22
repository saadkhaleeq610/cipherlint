"""C++ compiler detection and invocation.

CipherLint prefers GNU g++ (as described in the proposal) and falls back to
clang++ and then to Microsoft cl.exe (loaded through vcvars64.bat) so the
tool also works on Windows machines that only have Visual Studio installed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

IS_WINDOWS = os.name == "nt"
EXE = ".exe" if IS_WINDOWS else ""


@dataclass
class Compiler:
    kind: str  # "gcc" | "clang" | "msvc"
    path: str
    env: dict | None = None
    version: str = ""

    @property
    def display(self) -> str:
        return f"{self.kind} ({self.path})"


@dataclass
class BuildResult:
    ok: bool
    command: list[str]
    output: str
    binary: Path | None = None
    notes: list[str] = field(default_factory=list)


_cached: Compiler | None | bool = False  # False = not probed yet


def _msvc_environment() -> dict | None:
    """Return the environment produced by vcvars64.bat, or None."""
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / \
        "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    candidates: list[Path] = []
    if vswhere.exists():
        try:
            out = subprocess.run(
                [str(vswhere), "-latest", "-products", "*", "-requires",
                 "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property",
                 "installationPath"],
                capture_output=True, text=True, timeout=30).stdout.strip()
            for line in out.splitlines():
                candidates.append(Path(line.strip()) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat")
        except (OSError, subprocess.SubprocessError):
            pass
    for root in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                 os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        for year in ("2022", "2019", "2017"):
            for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
                candidates.append(Path(root) / "Microsoft Visual Studio" / year / edition /
                                  "VC" / "Auxiliary" / "Build" / "vcvars64.bat")
    vcvars = next((c for c in candidates if c.exists()), None)
    if vcvars is None:
        return None
    fd, bat = tempfile.mkstemp(suffix=".bat")
    os.close(fd)
    marker = "__CIPHERLINT_ENV__"
    try:
        with open(bat, "w", encoding="mbcs" if IS_WINDOWS else "utf-8") as fh:
            fh.write(f'@echo off\r\ncall "{vcvars}"\r\necho {marker}\r\nset\r\n')
        proc = subprocess.run(["cmd.exe", "/d", "/c", bat], capture_output=True, text=True,
                              timeout=120, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    finally:
        try:
            os.remove(bat)
        except OSError:
            pass
    if marker not in proc.stdout:
        return None
    env: dict[str, str] = {}
    for line in proc.stdout.split(marker, 1)[1].splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    path_value = env.get("Path") or env.get("PATH") or ""
    if not shutil.which("cl", path=path_value):
        return None
    return env


def find_compiler(preferred: str | None = None) -> Compiler | None:
    """Locate a C++ compiler. ``preferred`` may be gcc, clang or msvc."""
    global _cached
    if preferred is None and _cached is not False:
        return _cached  # type: ignore[return-value]
    order = ["gcc", "clang", "msvc"]
    if preferred:
        order = [preferred] + [o for o in order if o != preferred]
    found: Compiler | None = None
    for kind in order:
        if kind == "gcc":
            exe = os.environ.get("CXX") if os.environ.get("CXX", "").endswith(("g++", "g++.exe")) else None
            exe = exe or shutil.which("g++")
            if exe:
                found = Compiler("gcc", exe)
                break
        elif kind == "clang":
            exe = shutil.which("clang++")
            if exe:
                found = Compiler("clang", exe)
                break
        elif kind == "msvc" and IS_WINDOWS:
            env = _msvc_environment()
            if env:
                path_value = env.get("Path") or env.get("PATH") or ""
                found = Compiler("msvc", shutil.which("cl", path=path_value) or "cl.exe", env)
                break
    if preferred is None:
        _cached = found
    return found


def compile_cpp(compiler: Compiler, sources: list[Path], output: Path, *,
                include_dirs: list[Path] | None = None, optimize: bool = True,
                link: bool = True, std: str = "c++17", extra: list[str] | None = None,
                obj_dir: Path | None = None, cwd: Path | None = None,
                big_stack: bool = False, timeout: int = 600) -> BuildResult:
    include_dirs = include_dirs or []
    extra = extra or []
    if compiler.kind in ("gcc", "clang"):
        cmd = [compiler.path, f"-std={std}"]
        if optimize:
            cmd.append("-O2")
        cmd += ["-Wall", "-Wno-unused-parameter"]
        for inc in include_dirs:
            cmd += ["-I", str(inc)]
        if not link:
            cmd.append("-fsyntax-only")
        cmd += [str(s) for s in sources]
        if link:
            cmd += ["-o", str(output)]
            if big_stack and IS_WINDOWS:
                cmd.append("-Wl,--stack,16777216")
        cmd += extra
        env = None
    else:
        obj_dir = obj_dir or output.parent / "obj"
        obj_dir.mkdir(parents=True, exist_ok=True)
        cmd = [compiler.path, "/nologo", "/EHsc", f"/std:{std}", "/W3", "/utf-8",
               "/D_CRT_SECURE_NO_WARNINGS"]
        if optimize:
            cmd.append("/O2")
        for inc in include_dirs:
            cmd.append(f"/I{inc}")
        if not link:
            cmd.append("/c")
        cmd.append(f"/Fo{str(obj_dir)}{os.sep}")
        cmd += [str(s) for s in sources]
        if link:
            cmd.append(f"/Fe{output}")
            if big_stack:
                cmd += ["/link", "/STACK:16777216"]
        cmd += extra
        env = compiler.env
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", env=env,
                              cwd=str(cwd) if cwd else None, timeout=timeout)
    except subprocess.TimeoutExpired:
        return BuildResult(False, cmd, "compiler timed out")
    except OSError as exc:
        return BuildResult(False, cmd, f"could not run compiler: {exc}")
    out = (proc.stdout or "") + (proc.stderr or "")
    ok = proc.returncode == 0
    binary = output if (ok and link) else None
    return BuildResult(ok, cmd, out, binary)


def main() -> int:  # pragma: no cover - manual diagnostics
    comp = find_compiler()
    print(comp.display if comp else "no C++ compiler found")
    return 0 if comp else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
