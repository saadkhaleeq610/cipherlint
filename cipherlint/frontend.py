"""JSON interchange bridge between the Python engine and the C++ front-end."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .ingest import Workspace, write_manifest
from .ir import FileIR
from .toolchain import EXE

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_SRC = ROOT / "frontend" / "src"
FRONTEND_BIN = ROOT / "bin" / f"cipherlint_frontend{EXE}"


class FrontendError(Exception):
    pass


@dataclass
class ParseResult:
    files: dict[str, FileIR] = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    manifest: Path | None = None
    total_tokens: int = 0
    total_errors: int = 0


def _needs_build() -> bool:
    if not FRONTEND_BIN.exists():
        return True
    built = FRONTEND_BIN.stat().st_mtime
    return any(p.stat().st_mtime > built for p in FRONTEND_SRC.glob("*.*"))


def ensure_frontend(verbose: bool = False) -> Path:
    if _needs_build():
        import importlib.util

        spec = importlib.util.spec_from_file_location("cipherlint_build", ROOT / "build.py")
        mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        try:
            mod.build(quiet=not verbose)
        except RuntimeError as exc:
            if FRONTEND_BIN.exists():
                return FRONTEND_BIN  # keep using the stale binary
            raise FrontendError(str(exc)) from None
    return FRONTEND_BIN


def run_frontend(ws: Workspace, ir_dir: Path, tokens: bool = True, verbose: bool = False) -> ParseResult:
    exe = ensure_frontend(verbose)
    manifest, mapping = write_manifest(ws, ir_dir)
    for out in mapping.values():
        if out.exists():
            out.unlink()
    result = ParseResult(manifest=manifest)
    status: dict[str, tuple[str, str]] = {}

    def run(args: list[str], timeout: int) -> str:
        try:
            proc = subprocess.run([str(exe)] + args, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=timeout)
            return proc.stdout
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or ""
            return out.decode("utf-8", "replace") if isinstance(out, bytes) else out

    flags = ["--tokens"] if tokens else []
    out = run(flags + ["--manifest", str(manifest)], timeout=60 + 5 * len(mapping))
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] in ("OK", "SKIP"):
            status[parts[1]] = (parts[0], "\t".join(parts[2:]))

    # Files the batch run did not reach (crash/timeout) are retried one by one.
    for src, dst in mapping.items():
        if str(src) in status or dst.exists():
            continue
        single = run(flags + ["-o", str(dst), str(src)], timeout=120)
        if not dst.exists():
            status[str(src)] = ("SKIP", "front-end failed on this file" + (f": {single[:200]}" if single else ""))

    for src, dst in mapping.items():
        rel = ws.rel(src)
        st = status.get(str(src))
        if st and st[0] == "SKIP":
            result.skipped.append((rel, st[1]))
            continue
        if not dst.exists():
            result.skipped.append((rel, "no output from front-end"))
            continue
        try:
            data = json.loads(dst.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            result.skipped.append((rel, f"invalid JSON from front-end: {exc}"))
            continue
        fir = FileIR(data, src, rel)
        result.files[rel] = fir
        result.total_tokens += int(data.get("token_count", 0))
        result.total_errors += len(fir.errors)
    return result


def show(target: Path, what: str) -> int:
    """Pass-through for --show tokens|ast|symbols (prints to stdout)."""
    exe = ensure_frontend()
    proc = subprocess.run([str(exe), f"--print-{what}", str(target)])
    return proc.returncode
