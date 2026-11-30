"""Multi-Context Engine: evaluates the active .hch rules over the project."""

from __future__ import annotations

from dataclasses import dataclass, field

from .conditions import EvalContext, Site, mask_literals
from .graph import ProjectGraph
from .hch import Rule, RuleTable

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

CWE_CATALOG = {
    "CWE-120": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-190": "Integer Overflow or Wraparound",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-134": "Use of Externally-Controlled Format String",
    "CWE-401": "Missing Release of Memory after Effective Lifetime",
}


@dataclass
class Finding:
    rule_ids: list[str]
    cwe: str | None
    title: str
    severity: str
    mode: str
    file: str
    line: int
    col: int
    function: str
    snippet: str
    message: str
    explanation: str
    fix: str
    confidence: str
    related: list[dict] = field(default_factory=list)
    rewrites: list[tuple[Rule, Site]] = field(default_factory=list, repr=False)
    fix_status: str = ""       # filled by the transpiler: applied / manual / ""

    @property
    def rule_id(self) -> str:
        return ", ".join(self.rule_ids)

    @property
    def cwe_name(self) -> str:
        return CWE_CATALOG.get(self.cwe or "", self.title)

    def to_dict(self) -> dict:
        return {
            "rule_ids": self.rule_ids, "cwe": self.cwe, "cwe_name": self.cwe_name if self.cwe else None,
            "title": self.title, "severity": self.severity, "mode": self.mode, "file": self.file,
            "line": self.line, "col": self.col, "function": self.function, "snippet": self.snippet,
            "message": self.message, "explanation": self.explanation, "fix": self.fix,
            "confidence": self.confidence, "related": self.related, "safe_fix": self.fix_status or None,
        }


class Engine:
    def __init__(self, table: RuleTable, graph: ProjectGraph, mode: str):
        self.table = table
        self.graph = graph
        self.mode = mode
        self.rules = table.for_mode(mode)
        self.rule_hits: dict[str, int] = {}
        self.errors: list[str] = []

    def run(self) -> list[Finding]:
        findings: list[Finding] = []
        contexts = {"file": EvalContext(self.graph, "file"), "project": EvalContext(self.graph, "project")}
        for rule in self.rules:
            ctx = contexts[rule.scope]
            gen = next(c for c in rule.compiled if c.cond.generator and not c.negated)
            filters = [c for c in rule.compiled if c is not gen]
            hits = 0
            try:
                for site in gen.cond.generate(ctx):
                    if all(c.cond.test(ctx, site) != c.negated for c in filters):
                        findings.append(self._finding(rule, site))
                        hits += 1
            except Exception as exc:  # a broken rule must not abort the scan
                self.errors.append(f"rule {rule.id}: internal error: {exc!r}")
            self.rule_hits[rule.id] = hits
        findings = self._dedupe(findings)
        findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id))
        return findings

    def _finding(self, rule: Rule, site: Site) -> Finding:
        f = site.file
        related = [{"file": r[0], "line": r[1], "role": r[2]} for r in site.related]
        if f.kind == "header":
            consumers = sorted(self.graph.includers_closure(f.rel))
            for c in consumers[:10]:
                related.append({"file": c, "line": 0, "role": f"includes {f.rel} (consumer)"})
        func = site.func.name if site.func else ""
        if not site.detail and site.node is not None:
            text = " ".join(f.text(site.node).split())
            if site.ctx is not None and site.ctx.pseudo == "ctor":
                text = f"{site.node.get('type', '')} {text}".strip()
            if len(text) > 90:
                text = text[:87] + "..."
            where = f" in {site.func.base}()" if site.func else ""
            site.detail = f"{rule.message}: '{text}'{where}"
        snippet = f.line_text(site.line).strip()
        explanation = site.detail
        if rule.cwe == "CWE-798":   # never print a hard-coded secret in full (terminal, HTML or JSON)
            snippet = mask_literals(snippet)
            explanation = mask_literals(explanation)   # e.g. 'macro API_KEY expands to "..."'
        return Finding(
            rule_ids=[rule.id], cwe=rule.cwe, title=rule.title, severity=rule.severity,
            mode=self.mode, file=f.rel, line=site.line, col=site.col, function=func,
            snippet=snippet, message=rule.message,
            explanation=explanation, fix=rule.fix, confidence=site.confidence, related=related,
            rewrites=[(rule, site)] if rule.rewrite else [])

    @staticmethod
    def _dedupe(findings: list[Finding]) -> list[Finding]:
        merged: dict[tuple, Finding] = {}
        order: list[tuple] = []
        for fd in findings:
            key = (fd.cwe or fd.rule_ids[0], fd.file, fd.line)
            cur = merged.get(key)
            if cur is None:
                merged[key] = fd
                order.append(key)
                continue
            if SEVERITY_RANK[fd.severity] > SEVERITY_RANK[cur.severity]:
                fd.rule_ids = cur.rule_ids + [r for r in fd.rule_ids if r not in cur.rule_ids]
                fd.rewrites = cur.rewrites + fd.rewrites
                fd.related = cur.related + [r for r in fd.related if r not in cur.related]
                if cur.confidence == "Confirmed":
                    fd.confidence = "Confirmed"
                merged[key] = fd
            else:
                cur.rule_ids += [r for r in fd.rule_ids if r not in cur.rule_ids]
                cur.rewrites += fd.rewrites
                cur.related += [r for r in fd.related if r not in cur.related]
                if fd.confidence == "Confirmed":
                    cur.confidence = "Confirmed"
                if not cur.fix and fd.fix:
                    cur.fix = fd.fix
        return [merged[k] for k in order]
