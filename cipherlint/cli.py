"""Command-line driver: ingestion -> C++ front-end -> graph -> rules -> Safe-Fix -> reports."""

from __future__ import annotations

import argparse
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path

from . import __version__, backends
from .builder import BuildReport, build as build_binary
from .engine import SEVERITY_RANK, Engine
from .frontend import FrontendError, run_frontend, show
from .graph import ProjectGraph
from .hch import MODE_ALIASES, HchError, load_rules
from .ingest import IngestError, prepare
from .report import ScanReport, color_supported, print_dashboard, write_html, write_json
from .scoring import summarize
from .toolchain import EXE
from .transpiler import Transpiler

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = ROOT / "sec_rules.hch"

EXIT_OK, EXIT_FINDINGS, EXIT_INPUT, EXIT_INTERNAL = 0, 1, 2, 3


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="cipherlint",
        description="CipherLint: multi-context static security analyzer and Safe-Fix transpiler "
                    "for C/C++ projects.",
        epilog="examples:\n"
               "  python cipherlint.py test_project/ --mode security\n"
               "  python cipherlint.py test_project/ --mode optimize\n"
               "  python cipherlint.py https://github.com/<owner>/<repo> --mode strict\n"
               "  python cipherlint.py --list-rules\n"
               "  python cipherlint.py test_project/util.cpp --show ast",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="project folder, single C/C++ file, or public GitHub URL")
    ap.add_argument("--mode", default="security",
                    help="analysis context: security | optimize | strict (default: security)")
    ap.add_argument("--rules", default=str(DEFAULT_RULES), help="rule file (default: sec_rules.hch)")
    ap.add_argument("--out", default="cipherlint_out", help="output directory (default: ./cipherlint_out)")
    ap.add_argument("--branch", help="branch to clone for GitHub targets")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip files/directories matching GLOB (repeatable)")
    ap.add_argument("--no-fix", action="store_true", help="do not run the Safe-Fix transpiler")
    ap.add_argument("--no-build", action="store_true", help="do not compile output.cpp")
    ap.add_argument("--build-clone", action="store_true",
                    help="also compile the Safe-Fix output of a cloned GitHub repository "
                         "(off by default: it runs the compiler on code you did not write)")
    ap.add_argument("--compiler", choices=["gcc", "clang", "msvc"], help="force a C++ compiler")
    ap.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], type=str.upper,
                    help="exit with status 1 if a finding of this severity or higher exists")
    ap.add_argument("--limit", type=int, default=None, help="show at most N findings on the console")
    ap.add_argument("--list-rules", action="store_true", help="print the rule table loaded from the .hch file")
    ap.add_argument("--show", choices=["tokens", "ast", "symbols", "tac"],
                    help="print the lexer tokens, AST, symbol table or three-address code of one file")
    ap.add_argument("--emit", action="append", default=[], metavar="TARGET",
                    help="code generation back end(s): python (C/C++ -> Python translation) and/or "
                         "tac (three-address code + optimiser); repeatable or comma-separated. "
                         "--mode optimize always emits tac")
    ap.add_argument("--no-color", action="store_true", help="disable coloured output")
    ap.add_argument("-v", "--verbose", action="store_true", help="more detail")
    ap.add_argument("--version", action="version", version=f"CipherLint {__version__}")
    return ap


def _fail(msg: str, code: int) -> int:
    print(f"cipherlint: error: {msg}", file=sys.stderr)
    return code


def list_rules(table, color: bool) -> None:
    from .report import SEV_STYLE, Style

    s = Style(color)
    print(s(f" Rule table loaded from {table.path} ({len(table)} rules)", "bold"))
    for ctx, rules in table.contexts.items():
        print()
        print(s(f" CONTEXT {ctx}  (--mode {ctx})", "bold", "magenta"))
        for r in rules:
            flag = "" if r.enabled else s(" [disabled]", "dim")
            print(f"  {s(r.id.ljust(8), 'bold')} {s(r.severity.ljust(8), *SEV_STYLE[r.severity])} "
                  f"{(r.cwe or '-').ljust(8)} {r.scope.ljust(7)} {r.title}{flag}")
            print(s(f"           match: {r.match_text}", "dim"))
            if r.rewrite:
                print(s(f"           rewrite: {r.rewrite[0]}({', '.join(r.rewrite[1])})", "dim"))


def _show_tac(p: Path) -> int:
    import tempfile

    ws = prepare(str(p))
    tmp = Path(tempfile.mkdtemp(prefix="cipherlint_tac_"))
    try:
        parsed = run_frontend(ws, tmp)
        if not parsed.files:
            return _fail("the file could not be parsed", EXIT_INTERNAL)
        fir = next(iter(parsed.files.values()))
        print(backends.show_tac(fir, fir.macros))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return EXIT_OK


def _clean_outputs(out: Path) -> None:
    for name in ("fixed", "ir", "obj", "tac", "python"):
        p = out / name
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
    for name in ("output.cpp", f"cipherlint_fixed{EXE}", "build.log"):
        p = out / name
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass


def should_build(no_build: bool, is_clone: bool, build_clone: bool) -> bool:
    """Compile the fixed output unless disabled, and never for a clone without --build-clone."""
    return not no_build and (not is_clone or build_clone)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    color = not args.no_color and color_supported()
    mode = MODE_ALIASES.get(args.mode.lower())
    if mode is None:
        return _fail(f"unknown mode '{args.mode}' (use security, optimize or strict)", EXIT_INPUT)

    try:
        table = load_rules(args.rules)
    except HchError as exc:
        return _fail(f"invalid rule file: {exc}", EXIT_INPUT)
    except OSError as exc:
        return _fail(f"cannot read rule file: {exc}", EXIT_INPUT)

    if args.list_rules:
        list_rules(table, color)
        return EXIT_OK
    if not args.target:
        build_parser().print_usage(sys.stderr)
        return _fail("a target folder, file or GitHub URL is required", EXIT_INPUT)
    if args.show:
        p = Path(args.target)
        if not p.is_file():
            return _fail("--show needs a single C/C++ file", EXIT_INPUT)
        try:
            if args.show == "tac":
                return _show_tac(p)
            return show(p, args.show)
        except FrontendError as exc:
            return _fail(str(exc), EXIT_INTERNAL)
        except IngestError as exc:
            return _fail(str(exc), EXIT_INPUT)
    emit = {x.strip().lower() for e in args.emit for x in e.split(",") if x.strip()}
    bad = emit - {"python", "tac"}
    if bad:
        return _fail(f"unknown --emit target(s): {', '.join(sorted(bad))} (use python, tac)", EXIT_INPUT)
    if mode == "optimize":
        emit.add("tac")
    if not table.for_mode(mode):
        return _fail(f"the rule file defines no rules for CONTEXT {mode}", EXIT_INPUT)

    timings: dict[str, float] = {}
    t0 = time.perf_counter()
    try:
        ws = prepare(args.target, branch=args.branch, excludes=args.exclude)
    except IngestError as exc:
        return _fail(str(exc), EXIT_INPUT)
    timings["ingest"] = time.perf_counter() - t0
    try:
        if not ws.files:
            return _fail(f"no C/C++ source or header files (.cpp .cc .cxx .h .hpp) found in {args.target}",
                         EXIT_INPUT)
        out = Path(args.out).resolve()
        out.mkdir(parents=True, exist_ok=True)
        _clean_outputs(out)

        t = time.perf_counter()
        try:
            parsed = run_frontend(ws, out / "ir", verbose=args.verbose)
        except FrontendError as exc:
            return _fail(f"C++ front-end unavailable: {exc}", EXIT_INTERNAL)
        timings["frontend"] = time.perf_counter() - t
        if not parsed.files:
            return _fail("none of the discovered files could be parsed", EXIT_INTERNAL)

        t = time.perf_counter()
        graph = ProjectGraph(parsed.files)
        timings["graph"] = time.perf_counter() - t

        t = time.perf_counter()
        engine = Engine(table, graph, mode)
        findings = engine.run()
        timings["rules"] = time.perf_counter() - t
        summary = summarize(findings, [{"errors": len(f.errors)} for f in parsed.files.values()])

        tr = br = None
        if mode == "security" and not args.no_fix:
            t = time.perf_counter()
            tr = Transpiler(ws, graph, findings, out).run()
            timings["transpile"] = time.perf_counter() - t
            if should_build(args.no_build, ws.is_clone, args.build_clone):
                t = time.perf_counter()
                mains = sum(len(graph.defs.get(n, [])) for n in ("main", "wmain", "WinMain", "wWinMain"))
                br = build_binary(tr, out, mains, list(parsed.files), args.compiler)
                timings["build"] = time.perf_counter() - t
            elif not args.no_build:   # a clone without --build-clone: say so instead of staying silent
                br = BuildReport("skipped", message="cloned repository, not compiled "
                                                    "(add --build-clone to compile it)")

        tac_sum = py_sum = None
        if "tac" in emit:
            t = time.perf_counter()
            tac_sum = backends.emit_tac(graph, out)
            timings["tac"] = time.perf_counter() - t
        if "python" in emit:
            t = time.perf_counter()
            py_sum = backends.emit_python(graph, out, ws.url or args.target)
            timings["python"] = time.perf_counter() - t

        files_info = [{"file": rel, "type": f.kind, "tokens": int(f.data.get("token_count", 0)),
                       "functions": len(f.funcs), "errors": len(f.errors)}
                      for rel, f in sorted(parsed.files.items())]
        rep = ScanReport(
            target=args.target, mode=mode, rules_file=str(Path(args.rules).resolve()),
            rules=table.for_mode(mode), findings=findings, summary=summary, files=files_info,
            skipped=parsed.skipped, graph_stats=graph.stats(), timings=timings,
            tokens=parsed.total_tokens, timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            out_dir=out, rule_hits=engine.rule_hits, engine_errors=engine.errors, transpile=tr,
            build=br, is_clone=ws.is_clone, url=ws.url, tac=tac_sum, python=py_sum)
        write_html(rep, out / "audit_report.html")
        write_json(rep, out / "cipherlint_report.json")
        print_dashboard(rep, color, verbose=args.verbose, limit=args.limit)
    finally:
        ws.cleanup()
        if ws.is_clone:
            print(f" (temporary clone of {ws.url} removed)")

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in findings):
            return EXIT_FINDINGS
    return EXIT_OK
