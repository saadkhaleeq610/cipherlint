"""Reporting: colour CLI dashboard, standalone audit_report.html and JSON output."""

from __future__ import annotations

import html
import json
import os
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .engine import CWE_CATALOG, Finding

SCORE_LABEL = {
    "security": "Project Security Health Score",
    "optimize": "Project Performance Health Score",
    "strict": "Project Correctness Health Score",
}
MODE_TITLE = {"security": "Security", "optimize": "Performance", "strict": "Strict Error Checking"}


@dataclass
class ScanReport:
    target: str
    mode: str
    rules_file: str
    rules: list
    findings: list[Finding]
    summary: dict
    files: list[dict]
    skipped: list[tuple[str, str]]
    graph_stats: dict
    timings: dict[str, float]
    tokens: int
    timestamp: str
    out_dir: Path
    rule_hits: dict[str, int] = field(default_factory=dict)
    engine_errors: list[str] = field(default_factory=list)
    transpile: object | None = None
    build: object | None = None
    is_clone: bool = False
    url: str = ""
    tac: object | None = None
    python: object | None = None

    def to_dict(self) -> dict:
        tr, b = self.transpile, self.build
        return {
            "tool": "CipherLint", "version": __version__, "timestamp": self.timestamp,
            "target": self.target, "github_url": self.url or None, "mode": self.mode,
            "rules_file": self.rules_file,
            "rules": [{"id": r.id, "cwe": r.cwe, "title": r.title, "severity": r.severity,
                       "scope": r.scope, "match": r.match_text, "hits": self.rule_hits.get(r.id, 0)}
                      for r in self.rules],
            "files": self.files, "skipped": [{"file": f, "reason": r} for f, r in self.skipped],
            "graph": self.graph_stats, "timings_seconds": self.timings, "tokens": self.tokens,
            "health": self.summary,
            "cwe_summary": dict(Counter(f.cwe for f in self.findings if f.cwe)),
            "findings": [f.to_dict() for f in self.findings],
            "safe_fix": None if tr is None else {
                "output_cpp": str(tr.output_cpp), "fixed_dir": str(tr.fixed_dir),
                "changed_files": tr.changed_files, "applied": tr.applied, "manual": tr.manual,
                "records": [r.__dict__ for r in tr.records]},
            "build": None if b is None else {
                "status": b.status, "compiler": b.compiler, "strategy": b.strategy,
                "binary": str(b.binary) if b.binary else None, "message": b.message,
                "log": str(b.log) if b.log else None},
            "intermediate_code": None if self.tac is None else self.tac.to_dict(),
            "python_translation": None if self.python is None else self.python.to_dict(),
            "engine_errors": self.engine_errors,
        }


# --------------------------------------------------------------------------
# CLI dashboard
# --------------------------------------------------------------------------

class Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, *codes: str) -> str:
        if not self.enabled or not codes:
            return text
        table = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "blue": "34",
                 "magenta": "35", "cyan": "36", "white": "37", "bred": "91", "byellow": "93",
                 "bgred": "41", "bgyellow": "43", "bgblue": "44", "bggreen": "42", "bgmagenta": "45"}
        return "\033[" + ";".join(table[c] for c in codes) + "m" + text + "\033[0m"


SEV_STYLE = {"CRITICAL": ("bold", "white", "bgred"), "HIGH": ("bold", "bred"),
             "MEDIUM": ("bold", "byellow"), "LOW": ("bold", "cyan")}
BAND_STYLE = {"Excellent": ("bold", "green"), "Good": ("bold", "green"),
              "Needs Improvement": ("bold", "byellow"), "High Risk": ("bold", "bred"),
              "Critical Risk": ("bold", "white", "bgred"),
              "Not analysed": ("bold", "white")}


def color_supported(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return bool(os.environ.get("FORCE_COLOR"))
    if os.name == "nt":
        os.system("")  # enables ANSI escape processing in the Windows console
    return True


def _unicode_ok() -> bool:
    enc = (getattr(sys.stdout, "encoding", "") or "").lower()
    return "utf" in enc


def print_dashboard(rep: ScanReport, color: bool, verbose: bool = False, limit: int | None = None) -> None:
    s = Style(color)
    uni = _unicode_ok()
    hr = ("─" if uni else "-") * 78
    full, empty = ("█", "░") if uni else ("#", ".")
    arrow = "↳" if uni else "->"
    p = print

    p(s(" CipherLint " + __version__, "bold", "cyan") + s("  ·  Multi-Context Static Security Analyzer", "dim")
      if uni else s(" CipherLint " + __version__, "bold", "cyan") + s(" - Multi-Context Static Security Analyzer", "dim"))
    p(s(hr, "dim"))
    n_src = sum(1 for f in rep.files if f["type"] == "source")
    n_hdr = len(rep.files) - n_src
    target = rep.url or rep.target
    p(f" {s('Target', 'bold')}    {target}  ({len(rep.files)} files: {n_src} source, {n_hdr} header"
      f"{', ' + str(len(rep.skipped)) + ' skipped' if rep.skipped else ''})")
    p(f" {s('Mode', 'bold')}      {s(MODE_TITLE.get(rep.mode, rep.mode).upper(), 'bold', 'magenta')}"
      f"   ({len(rep.rules)} rules from {Path(rep.rules_file).name})")
    t = rep.timings
    p(f" {s('Pipeline', 'bold')}  ingest {t.get('ingest', 0):.2f}s · lex+parse {t.get('frontend', 0):.2f}s "
      f"({rep.tokens:,} tokens) · graph {t.get('graph', 0):.2f}s · rules {t.get('rules', 0):.2f}s"
      .replace("·", "·" if uni else "|"))
    p(f" {s('Graph', 'bold')}     {rep.graph_stats.get('include_edges', 0)} include edges, "
      f"{rep.graph_stats.get('functions_defined', 0)} functions, "
      f"{rep.graph_stats.get('call_edges', 0)} call edges "
      f"({rep.graph_stats.get('cross_file_call_edges', 0)} cross-file)")
    p()

    shown = rep.findings if limit is None else rep.findings[:limit]
    if not rep.findings and rep.summary["band"] == "Not analysed":
        p(s(" No file could be analysed. This result is not a security assessment.", "bold", "byellow"))
    elif not rep.findings:
        p(s(" No findings: the project is clean under this context.", "bold", "green"))
    else:
        p(s(" FINDINGS", "bold"))
        for fd in shown:
            label = f"[{fd.severity}]".ljust(10)
            ident = (fd.cwe or fd.rule_ids[0]).ljust(8)
            loc = f"{fd.file}:{fd.line}"
            conf = "" if fd.confidence == "Confirmed" else s(" (potential)", "dim")
            p(f" {s(label, *SEV_STYLE[fd.severity])} {s(ident, 'bold')} {s(loc, 'cyan')}  "
              f"{s(fd.rule_id, 'dim')}{conf}")
            p(f"   {s(fd.title, 'bold')}: {fd.explanation or fd.message}")
            if fd.snippet:
                p(s(f"   {fd.line:>4} | {fd.snippet[:110]}", "dim"))
            for r in fd.related[:4]:
                where = f"{r['file']}:{r['line']}" if r.get("line") else r["file"]
                p(s(f"        {arrow} {where}  {r['role']}", "dim"))
            if fd.fix:
                status = f" [{fd.fix_status}]" if fd.fix_status else ""
                p(f"   {s('fix:', 'green')} {fd.fix}{s(status, 'green')}")
            if verbose:
                p(s(f"   message: {fd.message}", "dim"))
        if limit is not None and len(rep.findings) > limit:
            p(s(f"   ... {len(rep.findings) - limit} more findings in the HTML/JSON report", "dim"))
    p()
    p(s(" SUMMARY", "bold"))
    c = rep.summary["counts"]
    potential = sum(1 for f in rep.findings if f.confidence != "Confirmed")
    p("   " + "   ".join(s(f"{k} {c[k]}", *SEV_STYLE[k]) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
      + f"     ({len(rep.findings)} findings, {potential} potential)")
    if rep.mode == "security" and rep.findings:
        cwes = Counter(f.cwe for f in rep.findings if f.cwe)
        times = "×" if uni else "x"
        p("   " + "  ".join(f"{k} {times}{v}" for k, v in sorted(cwes.items(), key=lambda kv: (-kv[1], kv[0]))))
    score, band = rep.summary["score"], rep.summary["band"]
    unscored = band == "Not analysed"
    filled = 0 if unscored else round(score / 5)
    bar = full * filled + empty * (20 - filled)
    p(f"   {s(SCORE_LABEL.get(rep.mode, 'Health Score'), 'bold')}  {s('n/a' if unscored else f'{score}/100', 'bold')}  "
      f"[{s(bar, *BAND_STYLE[band][:2])}]  {s(band, *BAND_STYLE[band])}")
    if not unscored:
        p(s(f"   score = {rep.summary['formula']} = 100 - {rep.summary['penalty']}", "dim"))
    partial = partial_note(rep.summary)
    if partial:
        p(s(f"   {partial}", "byellow"))

    tr, b = rep.transpile, rep.build
    if tr is not None:
        p()
        p(s(" SAFE-FIX", "bold"))
        p(f"   {tr.applied} rewrite(s) applied, {tr.manual} need manual review, "
          f"{len(tr.changed_files)} file(s) changed")
        p(f"   output.cpp   {tr.output_cpp}")
        p(f"   fixed copies {tr.fixed_dir}")
        if b is not None:
            st = {"built": ("green",), "compiled": ("green",), "failed": ("bred",), "skipped": ("byellow",)}[b.status]
            how = f" with {b.compiler.split(' ')[0]} ({b.strategy})" if b.strategy else ""
            p(f"   build        {s(b.status.upper(), 'bold', *st)}{how}: {b.message}")
            if b.binary:
                p(f"   binary       {b.binary}")
    if rep.tac is not None:
        tc = rep.tac
        p()
        p(s(" INTERMEDIATE CODE (three-address code)", "bold"))
        p(f"   {tc.functions} functions: {tc.original} instructions -> {s(str(tc.optimized), 'bold')} "
          f"after optimisation ({tc.reduction:.1f}% smaller)")
        if tc.stats:
            p("   passes: " + ", ".join(f"{k} {v}" for k, v in sorted(tc.stats.items(), key=lambda kv: -kv[1])))
        p(f"   {tc.optimized_path}")
    if rep.python is not None:
        py = rep.python
        p()
        p(s(" CROSS-LANGUAGE TRANSLATION (C/C++ -> Python)", "bold"))
        colour = "green" if py.translated == py.total else "byellow"
        p(f"   {s(f'{py.translated}/{py.total}', 'bold', colour)} functions translated -> {py.path}")
        for st in py.stubs[:6]:
            p(s(f"   not translated: {st['function']} ({st['file']}:{st['line']}): {st['reason']}", "dim"))
        if len(py.stubs) > 6:
            p(s(f"   ... {len(py.stubs) - 6} more in the JSON report", "dim"))
        p(f"   run it:  python \"{py.path}\"")
    p()
    p(s(" REPORTS", "bold"))
    p(f"   {rep.out_dir / 'audit_report.html'}")
    p(f"   {rep.out_dir / 'cipherlint_report.json'}")
    if rep.skipped:
        p()
        p(s(" SKIPPED FILES", "bold"))
        for f, r in rep.skipped[:10]:
            p(s(f"   {f}: {r}", "dim"))
    for e in rep.engine_errors:
        p(s(f" warning: {e}", "byellow"))


# --------------------------------------------------------------------------
# HTML report
# --------------------------------------------------------------------------

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#5d6778;--line:#e3e6eb;--accent:#3b5bdb;
--crit:#c92a2a;--high:#e8590c;--med:#d9a400;--low:#1c7ed6;--ok:#2b8a3e}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--ink:#e6e9ef;--muted:#9aa4b5;
--line:#2c3340;--accent:#7b93f5}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:var(--bg);color:var(--ink)}header{padding:28px 40px 18px;border-bottom:1px solid var(--line);
background:var(--card)}h1{margin:0;font-size:22px}h1 span{color:var(--accent)}h2{font-size:16px;margin:0 0 12px}
.sub{color:var(--muted);margin-top:4px}main{padding:24px 40px;max-width:1400px}
.grid{display:grid;grid-template-columns:260px 1fr;gap:20px}.card{background:var(--card);border:1px solid var(--line);
border-radius:10px;padding:18px 20px;margin-bottom:20px}.score{text-align:center}.score .num{font-size:44px;font-weight:700}
.band{display:inline-block;padding:3px 10px;border-radius:12px;font-weight:600;color:#fff}
.chips{display:flex;gap:10px;flex-wrap:wrap}.chip{border-radius:8px;padding:10px 14px;min-width:110px;
border:1px solid var(--line)}.chip b{display:block;font-size:22px}.sev{display:inline-block;min-width:74px;
text-align:center;padding:1px 6px;border-radius:4px;color:#fff;font-size:12px;font-weight:700}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);
vertical-align:top}th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase}
code,pre{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}pre{background:var(--bg);padding:8px 10px;
border-radius:6px;overflow:auto;margin:6px 0}details summary{cursor:pointer}.muted{color:var(--muted)}
.toolbar{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap}.toolbar button{border:1px solid var(--line);
background:var(--card);color:var(--ink);padding:4px 10px;border-radius:6px;cursor:pointer}
.toolbar button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.toolbar input{flex:1;min-width:200px;padding:5px 9px;border:1px solid var(--line);border-radius:6px;
background:var(--card);color:var(--ink)}.ok{color:var(--ok);font-weight:600}.bad{color:var(--crit);font-weight:600}
.pot{font-size:11px;border:1px solid var(--line);border-radius:4px;padding:0 4px;color:var(--muted)}
@media (max-width:900px){.grid{grid-template-columns:1fr}main,header{padding:16px}}
"""

_JS = """
const rows=[...document.querySelectorAll('tr.f')];let sev='ALL';
function apply(){const q=document.getElementById('q').value.toLowerCase();
rows.forEach(r=>{const ok=(sev==='ALL'||r.dataset.sev===sev)&&r.textContent.toLowerCase().includes(q);
r.style.display=ok?'':'none';const d=r.nextElementSibling;if(d&&d.classList.contains('d'))d.style.display=ok?'':'none';});}
document.querySelectorAll('.toolbar button').forEach(b=>b.onclick=()=>{
document.querySelectorAll('.toolbar button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
sev=b.dataset.sev;apply();});document.getElementById('q').oninput=apply;
"""

BAND_COLOR = {"Excellent": "#2b8a3e", "Good": "#5c940d", "Needs Improvement": "#d9a400",
              "High Risk": "#e8590c", "Critical Risk": "#c92a2a", "Not analysed": "#868e96"}


def _e(x) -> str:
    return html.escape(str(x), quote=True)


def partial_note(summary: dict) -> str:
    """One line warning that some files had parse errors, or '' when the analysis is complete."""
    if summary.get("status") != "Partial":
        return ""
    bad, total = summary.get("files_with_errors", 0), summary.get("files_total", 0)
    return (f"Partial analysis: {bad} of {total} file(s) had parse errors, "
            "so some problems in them may not be reported.")


def write_html(rep: ScanReport, path: Path) -> None:
    sm = rep.summary
    score, band = sm["score"], sm["band"]
    col = BAND_COLOR[band]
    circ = 2 * 3.14159 * 52
    unscored = band == "Not analysed"
    shown_score = "n/a" if unscored else score
    arc = 0 if unscored else circ * score / 100
    label = "score not available: no file could be analysed" if unscored else f"score {score}"
    score_detail = "" if unscored else (
        f'<div class="muted" style="font-size:12px;margin-top:6px"><code>{_e(sm["formula"])}</code>'
        f"<br>= 100 − {sm['penalty']}</div>")
    if partial_note(sm):
        score_detail += f'<p class="bad" style="font-size:13px">{_e(partial_note(sm))}</p>'
    gauge = (f'<svg width="140" height="140" viewBox="0 0 120 120" role="img" aria-label="{label}">'
             f'<circle cx="60" cy="60" r="52" fill="none" stroke="var(--line)" stroke-width="10"/>'
             f'<circle cx="60" cy="60" r="52" fill="none" stroke="{col}" stroke-width="10" '
             f'stroke-dasharray="{arc:.1f} {circ:.1f}" transform="rotate(-90 60 60)" '
             f'stroke-linecap="round"/><text x="60" y="68" text-anchor="middle" font-size="28" '
             f'font-weight="700" fill="currentColor">{shown_score}</text></svg>')
    c = sm["counts"]
    chips = "".join(f'<div class="chip"><span class="sev {k}">{k}</span><b>{c[k]}</b></div>'
                    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    potential = sum(1 for f in rep.findings if f.confidence != "Confirmed")

    # findings table
    frows = []
    for i, fd in enumerate(rep.findings):
        ident = fd.cwe or fd.rule_ids[0]
        pot = ' <span class="pot">potential</span>' if fd.confidence != "Confirmed" else ""
        rel = "".join(f"<li><code>{_e(r['file'])}{':' + str(r['line']) if r.get('line') else ''}</code> "
                      f"{_e(r['role'])}</li>" for r in fd.related)
        cwe_line = f"<p><b>{_e(fd.cwe)}</b>: {_e(CWE_CATALOG.get(fd.cwe, fd.title))}</p>" if fd.cwe else ""
        fix_status = f' <span class="ok">[{_e(fd.fix_status)}]</span>' if fd.fix_status else ""
        frows.append(
            f'<tr class="f" data-sev="{fd.severity}"><td><span class="sev {fd.severity}">{fd.severity}</span></td>'
            f"<td><b>{_e(ident)}</b></td><td>{_e(fd.title)}{pot}</td>"
            f"<td><code>{_e(fd.file)}:{fd.line}</code></td><td>{_e(fd.function)}</td>"
            f"<td class='muted'>{_e(fd.rule_id)}</td></tr>"
            f'<tr class="d"><td></td><td colspan="5"><details><summary>{_e(fd.explanation or fd.message)}'
            f"</summary>{cwe_line}<pre>{fd.line:>5} | {_e(fd.snippet)}</pre>"
            f"<p>{_e(fd.message)}</p>"
            + (f"<p><b>Fix:</b> {_e(fd.fix)}{fix_status}</p>" if fd.fix else "")
            + (f"<p><b>Related locations</b></p><ul>{rel}</ul>" if rel else "")
            + f"<p class='muted'>Confidence: {_e(fd.confidence)}</p></details></td></tr>")
    findings_html = ("<table><thead><tr><th>Severity</th><th>ID</th><th>Title</th><th>Location</th>"
                     "<th>Function</th><th>Rule</th></tr></thead><tbody>" + "".join(frows) +
                     "</tbody></table>") if frows else ('<p class="bad">No file could be analysed. This result is not a security assessment.</p>' if band == "Not analysed" else '<p class="ok">No findings under this context.</p>')

    # CWE breakdown
    cwe_html = ""
    if rep.mode == "security":
        counts = Counter(f.cwe for f in rep.findings if f.cwe)
        rows = "".join(f"<tr><td><b>{k}</b></td><td>{_e(v)}</td><td>{counts.get(k, 0)}</td></tr>"
                       for k, v in CWE_CATALOG.items())
        extra = "".join(f"<tr><td><b>{_e(k)}</b></td><td>(custom rule)</td><td>{n}</td></tr>"
                        for k, n in counts.items() if k not in CWE_CATALOG)
        cwe_html = (f'<div class="card"><h2>CWE categories</h2><table><thead><tr><th>CWE</th><th>Weakness</th>'
                    f"<th>Findings</th></tr></thead><tbody>{rows}{extra}</tbody></table></div>")

    # cross-file section
    xf = [f for f in rep.findings if any(r.get("file") and r["file"] != f.file for r in f.related)]
    gs = rep.graph_stats
    xf_rows = "".join(
        f"<tr><td><code>{_e(f.file)}:{f.line}</code></td><td>{_e(f.cwe or f.rule_id)}</td><td>"
        + "<br>".join(f"<code>{_e(r['file'])}{':' + str(r['line']) if r.get('line') else ''}</code> {_e(r['role'])}"
                      for r in f.related if r.get("file") != f.file) + "</td></tr>" for f in xf)
    graph_html = (
        f'<div class="card"><h2>Project graph and cross-file dependencies</h2>'
        f"<p>{gs.get('files', 0)} files · {gs.get('include_edges', 0)} include edges · "
        f"{gs.get('functions_defined', 0)} function definitions · {gs.get('call_edges', 0)} call edges "
        f"({gs.get('cross_file_call_edges', 0)} cross-file)</p>"
        + (f"<table><thead><tr><th>Origin</th><th>Issue</th><th>Linked locations</th></tr></thead>"
           f"<tbody>{xf_rows}</tbody></table>" if xf_rows else "<p class='muted'>No cross-file findings.</p>")
        + (f"<p class='muted'>External headers: {_e(', '.join(gs.get('external_includes', [])[:40]))}</p>"
           if gs.get("external_includes") else "")
        + "</div>")

    # safe-fix and build
    fix_html = ""
    tr, b = rep.transpile, rep.build
    if tr is not None:
        rec_rows = "".join(
            f"<tr><td><code>{_e(r.file)}:{r.line}</code></td><td>{_e(r.rule)}</td><td>{_e(r.action)}</td>"
            f"<td class='{'ok' if r.status == 'applied' else 'bad'}'>{_e(r.status)}</td><td>{_e(r.note)}</td></tr>"
            for r in tr.records)
        build_line = ""
        if b is not None:
            cls = "ok" if b.ok else "bad"
            build_line = (f"<p>Build: <span class='{cls}'>{_e(b.status)}</span> {_e(b.compiler)} "
                          f"{'(' + _e(b.strategy) + ')' if b.strategy else ''} — {_e(b.message)}</p>")
            if b.command:
                build_line += f"<pre>{_e(b.command)}</pre>"
        fix_html = (f'<div class="card"><h2>Safe-Fix transpiler</h2><p>{tr.applied} rewrite(s) applied, '
                    f"{tr.manual} need manual review. Output: <code>{_e(tr.output_cpp)}</code>; fixed copies "
                    f"in <code>{_e(tr.fixed_dir)}</code>. Original files were not modified.</p>{build_line}"
                    + (f"<table><thead><tr><th>Location</th><th>Rule</th><th>Action</th><th>Status</th>"
                       f"<th>Detail</th></tr></thead><tbody>{rec_rows}</tbody></table>" if rec_rows else "")
                    + "</div>")

    back_html = ""
    if rep.tac is not None:
        tc = rep.tac
        passes = "".join(f"<tr><td>{_e(k)}</td><td>{v}</td></tr>" for k, v in sorted(tc.stats.items()))
        back_html += (f'<div class="card"><h2>Intermediate code (three-address code)</h2>'
                      f"<p>{tc.functions} functions · {tc.original} instructions → <b>{tc.optimized}</b> after "
                      f"optimisation ({tc.reduction:.1f}% smaller). Files: <code>{_e(tc.optimized_path)}</code>, "
                      f"<code>{_e(tc.raw_path)}</code></p>"
                      + (f"<table><thead><tr><th>Optimisation pass</th><th>Changes</th></tr></thead>"
                         f"<tbody>{passes}</tbody></table>" if passes else "") + "</div>")
    if rep.python is not None:
        py = rep.python
        stub_rows = "".join(f"<tr><td><code>{_e(x['function'])}</code></td><td><code>{_e(x['file'])}:"
                            f"{x['line']}</code></td><td>{_e(x['reason'])}</td></tr>" for x in py.stubs)
        back_html += (f'<div class="card"><h2>Cross-language translation (C/C++ → Python)</h2>'
                      f"<p><b>{py.translated}/{py.total}</b> functions translated into "
                      f"<code>{_e(py.path)}</code>. Functions that cannot be translated faithfully become "
                      f"stubs that raise <code>NotImplementedError</code>.</p>"
                      + (f"<table><thead><tr><th>Function</th><th>Location</th><th>Reason</th></tr></thead>"
                         f"<tbody>{stub_rows}</tbody></table>" if stub_rows else "") + "</div>")
    rule_rows = "".join(
        f"<tr><td><b>{_e(r.id)}</b></td><td>{_e(r.cwe or '—')}</td><td>{_e(r.title)}</td>"
        f"<td><span class='sev {r.severity}'>{r.severity}</span></td><td>{_e(r.scope)}</td>"
        f"<td><code>{_e(r.match_text)}</code></td><td>{rep.rule_hits.get(r.id, 0)}</td></tr>" for r in rep.rules)
    files_rows = "".join(
        f"<tr><td><code>{_e(f['file'])}</code></td><td>{_e(f['type'])}</td><td>{f['tokens']}</td>"
        f"<td>{f['functions']}</td><td>{f['errors']}</td></tr>" for f in rep.files)
    skipped_rows = "".join(f"<tr><td><code>{_e(f)}</code></td><td>{_e(r)}</td></tr>" for f, r in rep.skipped)

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CipherLint audit report — {_e(rep.url or rep.target)}</title><style>{_CSS}</style></head><body>
<header><h1><span>CipherLint</span> audit report</h1>
<div class="sub">{_e(rep.url or rep.target)} · mode <b>{_e(MODE_TITLE.get(rep.mode, rep.mode))}</b> ·
{len(rep.files)} files · {rep.tokens:,} tokens · {_e(rep.timestamp)} · rules: {_e(Path(rep.rules_file).name)}
({len(rep.rules)} active) · CipherLint {__version__}</div></header>
<main>
<div class="grid">
 <div class="card score"><div>{gauge}</div><div style="margin:6px 0 8px">
 <span class="band" style="background:{col}">{_e(band)}</span></div>
 <div class="muted">{_e(SCORE_LABEL.get(rep.mode, 'Health Score'))}</div>
 {score_detail}</div>
 <div class="card"><h2>Severity summary</h2><div class="chips">{chips}</div>
 <p class="muted">{len(rep.findings)} findings ({potential} potential). Duplicate findings for the same
 weakness on the same line are merged. The score is a prioritisation metric, not a proof of exploitability.</p></div>
</div>
{cwe_html}
<div class="card"><h2>Findings</h2>
<div class="toolbar"><button class="on" data-sev="ALL">All</button><button data-sev="CRITICAL">Critical</button>
<button data-sev="HIGH">High</button><button data-sev="MEDIUM">Medium</button><button data-sev="LOW">Low</button>
<input id="q" placeholder="Filter by file, CWE, rule, text..."></div>
{findings_html}</div>
{graph_html}
{fix_html}
{back_html}
<div class="card"><h2>Rules evaluated ({_e(Path(rep.rules_file).name)})</h2><table><thead><tr><th>Rule</th>
<th>CWE</th><th>Title</th><th>Severity</th><th>Scope</th><th>Match</th><th>Hits</th></tr></thead>
<tbody>{rule_rows}</tbody></table></div>
<div class="card"><h2>Files scanned</h2><table><thead><tr><th>File</th><th>Type</th><th>Tokens</th>
<th>Functions</th><th>Parse diagnostics</th></tr></thead><tbody>{files_rows}</tbody></table>
{('<h2 style="margin-top:16px">Skipped</h2><table><tbody>' + skipped_rows + '</tbody></table>') if skipped_rows else ''}
</div>
</main><script>{_JS}</script></body></html>
"""
    path.write_text(doc, encoding="utf-8")


def write_json(rep: ScanReport, path: Path) -> None:
    path.write_text(json.dumps(rep.to_dict(), indent=2, default=str), encoding="utf-8")
