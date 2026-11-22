"""Code-generation back ends run over the whole project:

* ``tac``    -- three-address code (+ optimised TAC) in <out>/tac/
* ``python`` -- C/C++ -> Python translation in <out>/python/output.py
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import pygen, tac
from .graph import ProjectGraph
from .ir import FileIR


@dataclass
class TacSummary:
    functions: int
    original: int
    optimized: int
    stats: dict[str, int]
    optimized_path: Path
    raw_path: Path
    unsupported: int = 0

    @property
    def reduction(self) -> float:
        return 0.0 if not self.original else 100.0 * (self.original - self.optimized) / self.original

    def to_dict(self) -> dict:
        return {"functions": self.functions, "instructions_before": self.original,
                "instructions_after": self.optimized, "reduction_percent": round(self.reduction, 1),
                "passes": self.stats, "optimized_tac": str(self.optimized_path),
                "unoptimized_tac": str(self.raw_path), "unsupported_constructs": self.unsupported}


@dataclass
class PySummary:
    path: Path
    translated: int
    total: int
    stubs: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"output": str(self.path), "functions_translated": self.translated,
                "functions_total": self.total, "not_translated": self.stubs}


def ordered_files(graph: ProjectGraph) -> list[FileIR]:
    """Headers first, then sources, the file defining main() last."""
    mains = {fn.file.rel for name in ("main", "wmain") for fn in graph.defs.get(name, [])}
    return sorted(graph.files.values(), key=lambda f: (f.kind == "source", f.rel in mains, f.rel))


def emit_tac(graph: ProjectGraph, out_dir: Path) -> TacSummary:
    files = ordered_files(graph)
    raw = tac.generate_program(files, graph.macros, optimize=False)
    opt = tac.generate_program(files, graph.macros, optimize=True)
    d = out_dir / "tac"
    d.mkdir(parents=True, exist_ok=True)
    header = ("# CipherLint three-address code ({})\n# {} functions, {} instructions\n\n")
    raw_path, opt_path = d / "output.unoptimized.tac", d / "output.tac"
    raw_path.write_text(header.format("unoptimised", len(raw.functions), raw.original_size)
                        + raw.render(optimized=False) + "\n", encoding="utf-8")
    passes = "\n".join(f"#   {k}: {v}" for k, v in sorted(opt.stats.items()))
    opt_path.write_text(header.format("optimised", len(opt.functions), opt.optimized_size)
                        + f"# passes applied:\n{passes}\n\n" + opt.render() + "\n", encoding="utf-8")
    unsupported = sum(len(f.unsupported) for f in opt.functions)
    return TacSummary(len(opt.functions), opt.original_size, opt.optimized_size, opt.stats, opt_path,
                      raw_path, unsupported)


def emit_python(graph: ProjectGraph, out_dir: Path, title: str) -> PySummary:
    res = pygen.translate_project(ordered_files(graph), graph.macros, title)
    d = out_dir / "python"
    d.mkdir(parents=True, exist_ok=True)
    path = d / "output.py"
    path.write_text(res.code, encoding="utf-8")
    stubs = [{"function": f.name, "file": f.file, "line": f.line, "status": f.status, "reason": f.reason}
             for f in res.stubs]
    return PySummary(path, res.translated, len(res.functions), stubs)


def show_tac(fir: FileIR, macros: dict) -> str:
    raw = tac.generate_program([fir], macros, optimize=False)
    opt = tac.generate_program([fir], macros, optimize=True)
    lines = [f"# three-address code for {fir.rel}: {raw.original_size} instructions", "",
             raw.render(optimized=False), "",
             f"# after optimisation: {opt.optimized_size} instructions "
             f"({raw.original_size - opt.optimized_size} removed)"]
    lines += [f"#   {k}: {v}" for k, v in sorted(opt.stats.items())]
    lines += ["", opt.render()]
    return "\n".join(lines)
