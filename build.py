#!/usr/bin/env python3
"""Build the CipherLint C++ front-end (lexer, parser, symbol table, JSON bridge).

    python build.py              # auto-detect g++ -> clang++ -> MSVC
    python build.py --compiler gcc
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from cipherlint.toolchain import EXE, compile_cpp, find_compiler  # noqa: E402

SRC = ROOT / "frontend" / "src"
BIN = ROOT / "bin" / f"cipherlint_frontend{EXE}"


def build(preferred: str | None = None, quiet: bool = False) -> Path:
    compiler = find_compiler(preferred)
    if compiler is None:
        raise RuntimeError(
            "no C++ compiler found. Install g++ (MinGW-w64 / MSYS2 on Windows, "
            "build-essential on Linux) or Visual Studio with the C++ workload.")
    sources = sorted(SRC.glob("*.cpp"))
    BIN.parent.mkdir(parents=True, exist_ok=True)
    if not quiet:
        print(f"[build] compiler : {compiler.display}")
        print(f"[build] sources  : {', '.join(s.name for s in sources)}")
    result = compile_cpp(compiler, sources, BIN, include_dirs=[SRC],
                         obj_dir=ROOT / "build" / "obj", big_stack=True)
    if not result.ok:
        raise RuntimeError("front-end build failed:\n" + result.output)
    if not quiet:
        print(f"[build] output   : {BIN}")
    return BIN


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--compiler", choices=["gcc", "clang", "msvc"], help="force a compiler")
    args = ap.parse_args()
    try:
        build(args.compiler)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
