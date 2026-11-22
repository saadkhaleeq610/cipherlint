"""Binary synthesis: compiles the Safe-Fix output with g++ (or a fallback)."""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from pathlib import Path

from .toolchain import EXE, compile_cpp, find_compiler
from .transpiler import TranspileResult


@dataclass
class BuildReport:
    status: str                 # built | compiled | failed | skipped
    compiler: str = ""
    strategy: str = ""          # unity | multi-file | syntax-only
    binary: Path | None = None
    log: Path | None = None
    command: str = ""
    message: str = ""
    attempts: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status in ("built", "compiled")


def build(tr: TranspileResult, out_dir: Path, main_count: int, all_files: list[str],
          preferred: str | None = None) -> BuildReport:
    """Compile the Safe-Fix output. With exactly one main() the program is
    linked into a binary; otherwise (a library, or a repository containing
    several programs) the sources are compiled without linking."""
    has_main = main_count == 1
    compiler = find_compiler(preferred)
    if compiler is None:
        return BuildReport("skipped", message="no C++ compiler found (install g++)")
    if not tr.sources:
        return BuildReport("skipped", compiler.display, message="project has no source files to build")
    fixed = tr.fixed_dir
    inc_dirs = sorted({fixed / posixpath.dirname(rel) for rel in all_files} | {fixed}, key=str)
    for extra in ("include", "inc", "src"):
        if (fixed / extra).is_dir():
            inc_dirs.append(fixed / extra)
    binary = out_dir / f"cipherlint_fixed{EXE}"
    log_lines: list[str] = []
    report = BuildReport("failed", compiler.display)

    attempts: list[tuple[str, list[Path], bool]] = []
    if has_main:
        attempts.append(("unity", [tr.output_cpp], True))
        if len(tr.sources) > 1:
            attempts.append(("multi-file", [fixed / s for s in tr.sources], True))
    else:
        attempts.append(("syntax-only", [tr.output_cpp], False))
        if len(tr.sources) > 1:
            attempts.append(("syntax-only multi-file", [fixed / s for s in tr.sources], False))

    for strategy, sources, link in attempts:
        res = compile_cpp(compiler, sources, binary, include_dirs=inc_dirs, link=link,
                          obj_dir=out_dir / "obj", cwd=out_dir)
        cmd = " ".join(f'"{c}"' if " " in c else c for c in res.command)
        log_lines += [f"$ {cmd}", res.output.strip(), f"[exit: {'ok' if res.ok else 'failed'}]", ""]
        report.attempts.append(f"{strategy}: {'ok' if res.ok else 'failed'}")
        if res.ok:
            report.status = "built" if link else "compiled"
            report.strategy = strategy
            report.binary = res.binary
            report.command = cmd
            if link:
                report.message = f"binary written to {binary.name}"
            elif main_count > 1:
                report.message = (f"{main_count} main() functions (several programs): "
                                  "sources compiled without linking")
            else:
                report.message = "no main() found: sources compiled without linking"
            break
    else:
        report.message = "the fixed code did not compile; see build.log"
    log = out_dir / "build.log"
    log.write_text("\n".join(log_lines), encoding="utf-8")
    report.log = log
    return report
