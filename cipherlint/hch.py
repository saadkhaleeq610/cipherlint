"""Pre-processor for the CipherLint rule DSL (.hch header files).

Grammar (EBNF)::

    file       ::= { directive | context }
    directive  ::= "#" <rest of line>                  (ignored, e.g. #pragma once)
    context    ::= "CONTEXT" ID "{" { rule } "}"
    rule       ::= "RULE" ID "{" field { "," field } [ "," ] "}"
    field      ::= "cwe"      ":" ( CWE_ID | "NONE" )
                 | "title"    ":" STRING
                 | "severity" ":" ( "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" )
                 | "scope"    ":" ( "file" | "project" )
                 | "match"    ":" cond { "&&" cond }
                 | "message"  ":" STRING
                 | "fix"      ":" STRING
                 | "rewrite"  ":" action
                 | "enabled"  ":" ( "true" | "false" )
    cond       ::= [ "!" ] ID "(" [ arg { "," arg } ] ")"
    action     ::= ID [ "(" [ arg { "," arg } ] ")" ]
    arg        ::= STRING | WORD

Comments use // and /* */. WORD is any run of characters other than
whitespace and the punctuation  { } ( ) , : ! " (so CWE-120, strcpy|strcat,
new[] and cl_safe_$ are single words).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SCOPES = ("file", "project")
MODE_ALIASES = {
    "security": "security",
    "optimize": "optimize",
    "optimise": "optimize",
    "performance": "optimize",
    "strict": "strict",
}
REWRITE_ACTIONS = {
    # name: (min args, max args)
    "rename": (1, 1),
    "format_literal": (0, 0),
    "bound_format": (0, 0),
    "env_secret": (0, 0),
    "null_check": (0, 0),
    "checked_mul": (0, 0),
    "wrap_arg": (2, 2),
    "add_release": (0, 0),
}
REQUIRED_FIELDS = ("title", "severity", "scope", "match", "message")


class HchError(Exception):
    def __init__(self, message: str, path: str, line: int, col: int = 0):
        super().__init__(f"{path}:{line}:{col}: {message}")
        self.message = message
        self.path = path
        self.line = line
        self.col = col


@dataclass
class Token:
    kind: str  # WORD STRING PUNCT AND EOF
    value: str
    line: int
    col: int


@dataclass
class CondSpec:
    name: str
    args: list[str]
    negated: bool
    line: int

    def __str__(self) -> str:
        args = ", ".join(self.args)
        return f"{'!' if self.negated else ''}{self.name}({args})"


@dataclass
class Rule:
    id: str
    context: str
    title: str
    severity: str
    scope: str
    message: str
    conds: list[CondSpec]
    cwe: str | None = None
    fix: str = ""
    rewrite: tuple[str, list[str]] | None = None
    enabled: bool = True
    line: int = 0
    source: str = ""
    compiled: list = field(default_factory=list, repr=False)  # filled by the engine

    @property
    def match_text(self) -> str:
        return " && ".join(str(c) for c in self.conds)


@dataclass
class RuleTable:
    path: str
    contexts: dict[str, list[Rule]]

    def for_mode(self, mode: str) -> list[Rule]:
        ctx = MODE_ALIASES.get(mode.lower(), mode.lower())
        return [r for r in self.contexts.get(ctx, []) if r.enabled]

    @property
    def all_rules(self) -> list[Rule]:
        return [r for rules in self.contexts.values() for r in rules]

    def __len__(self) -> int:
        return len(self.all_rules)


# --------------------------------------------------------------------------
# lexer
# --------------------------------------------------------------------------

_PUNCT = set("{}(),:!")


def tokenize(text: str, path: str) -> list[Token]:
    toks: list[Token] = []
    i, line, col = 0, 1, 1
    n = len(text)
    at_line_start = True

    def adv(k: int = 1) -> None:
        nonlocal i, line, col
        for _ in range(k):
            if i < n and text[i] == "\n":
                line += 1
                col = 1
            else:
                col += 1
            i += 1

    while i < n:
        c = text[i]
        if c == "\n":
            adv()
            at_line_start = True
            continue
        if c in " \t\r\f\v":
            adv()
            continue
        if c == "#" and at_line_start:
            while i < n and text[i] != "\n":
                adv()
            continue
        at_line_start = False
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                adv()
            continue
        if text.startswith("/*", i):
            sl, sc = line, col
            end = text.find("*/", i + 2)
            if end < 0:
                raise HchError("unterminated comment", path, sl, sc)
            adv(end + 2 - i)
            continue
        if c == '"':
            sl, sc = line, col
            adv()
            buf = []
            while True:
                if i >= n or text[i] == "\n":
                    raise HchError("unterminated string", path, sl, sc)
                ch = text[i]
                if ch == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    buf.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, "\\" + nxt))
                    adv(2)
                    continue
                if ch == '"':
                    adv()
                    break
                buf.append(ch)
                adv()
            toks.append(Token("STRING", "".join(buf), sl, sc))
            continue
        if text.startswith("&&", i):
            toks.append(Token("AND", "&&", line, col))
            adv(2)
            continue
        if c in _PUNCT:
            toks.append(Token("PUNCT", c, line, col))
            adv()
            continue
        sl, sc = line, col
        start = i
        while i < n and not text[i].isspace() and text[i] not in _PUNCT and text[i] != '"' \
                and not text.startswith("&&", i) and not text.startswith("//", i) \
                and not text.startswith("/*", i):
            adv()
        toks.append(Token("WORD", text[start:i], sl, sc))
    toks.append(Token("EOF", "", line, col))
    return toks


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------

class _Parser:
    def __init__(self, toks: list[Token], path: str):
        self.t = toks
        self.p = 0
        self.path = path

    @property
    def cur(self) -> Token:
        return self.t[self.p]

    def error(self, msg: str, tok: Token | None = None):
        tok = tok or self.cur
        found = "end of file" if tok.kind == "EOF" else repr(tok.value)
        raise HchError(f"{msg} (found {found})", self.path, tok.line, tok.col)

    def accept(self, kind: str, value: str | None = None) -> Token | None:
        tok = self.cur
        if tok.kind == kind and (value is None or tok.value == value):
            self.p += 1
            return tok
        return None

    def expect(self, kind: str, value: str | None = None, what: str = "") -> Token:
        tok = self.accept(kind, value)
        if tok is None:
            self.error(f"expected {what or value or kind}")
        return tok  # type: ignore[return-value]

    def parse(self) -> dict[str, list[Rule]]:
        contexts: dict[str, list[Rule]] = {}
        while self.cur.kind != "EOF":
            kw = self.expect("WORD", what="'CONTEXT'")
            if kw.value != "CONTEXT":
                self.error("expected 'CONTEXT'", kw)
            name_tok = self.expect("WORD", what="context name")
            ctx = MODE_ALIASES.get(name_tok.value.lower(), name_tok.value.lower())
            self.expect("PUNCT", "{")
            rules = contexts.setdefault(ctx, [])
            while not self.accept("PUNCT", "}"):
                rules.append(self.parse_rule(ctx))
        return contexts

    def parse_rule(self, ctx: str) -> Rule:
        kw = self.expect("WORD", what="'RULE' or '}'")
        if kw.value != "RULE":
            self.error("expected 'RULE' or '}'", kw)
        rid = self.expect("WORD", what="rule identifier")
        self.expect("PUNCT", "{")
        fields: dict[str, object] = {}
        while True:
            if self.accept("PUNCT", "}"):
                break
            key_tok = self.expect("WORD", what="field name")
            key = key_tok.value.lower()
            if key in fields:
                self.error(f"duplicate field '{key}'", key_tok)
            self.expect("PUNCT", ":", "':'")
            if key == "match":
                fields[key] = self.parse_match()
            elif key == "rewrite":
                fields[key] = self.parse_action()
            elif key in ("title", "message", "fix"):
                tok = self.expect("STRING", what=f"string value for '{key}'")
                fields[key] = tok.value
            elif key in ("cwe", "severity", "scope", "enabled"):
                tok = self.accept("WORD") or self.accept("STRING")
                if tok is None:
                    self.error(f"expected value for '{key}'")
                fields[key] = tok.value
            else:
                self.error(f"unknown field '{key_tok.value}'", key_tok)
            fields.setdefault("_line_" + key, key_tok.line)
            if self.accept("PUNCT", "}"):
                break
            self.expect("PUNCT", ",", "',' or '}'")
        return self.build_rule(rid, ctx, fields)

    def parse_match(self) -> list[CondSpec]:
        conds = [self.parse_cond()]
        while self.accept("AND"):
            conds.append(self.parse_cond())
        return conds

    def parse_cond(self) -> CondSpec:
        neg = bool(self.accept("PUNCT", "!"))
        name = self.expect("WORD", what="condition name")
        args = self.parse_args(required=True)
        return CondSpec(name.value, args, neg, name.line)

    def parse_action(self) -> tuple[str, list[str], int]:
        name = self.expect("WORD", what="rewrite action")
        args = self.parse_args(required=False)
        return (name.value, args, name.line)

    def parse_args(self, required: bool) -> list[str]:
        if not self.accept("PUNCT", "("):
            if required:
                self.error("expected '('")
            return []
        args: list[str] = []
        if self.accept("PUNCT", ")"):
            return args
        while True:
            tok = self.accept("STRING") or self.accept("WORD")
            if tok is None:
                self.error("expected argument")
            args.append(tok.value)
            if self.accept("PUNCT", ")"):
                return args
            self.expect("PUNCT", ",", "',' or ')'")

    def build_rule(self, rid: Token, ctx: str, f: dict) -> Rule:
        for req in REQUIRED_FIELDS:
            if req not in f:
                raise HchError(f"rule {rid.value}: missing required field '{req}'", self.path, rid.line, rid.col)
        sev = str(f["severity"]).upper()
        if sev not in SEVERITIES:
            raise HchError(f"rule {rid.value}: severity must be one of {', '.join(SEVERITIES)}",
                           self.path, f["_line_severity"])
        scope = str(f["scope"]).lower()
        if scope not in SCOPES:
            raise HchError(f"rule {rid.value}: scope must be 'file' or 'project'", self.path, f["_line_scope"])
        cwe = f.get("cwe")
        if cwe is not None:
            cwe = str(cwe).upper()
            if cwe == "NONE":
                cwe = None
            elif not (cwe.startswith("CWE-") and cwe[4:].isdigit()):
                raise HchError(f"rule {rid.value}: invalid CWE identifier '{cwe}'", self.path, f["_line_cwe"])
        if ctx == "security" and cwe is None:
            raise HchError(f"rule {rid.value}: security rules must carry a CWE identifier",
                           self.path, rid.line, rid.col)
        rewrite = None
        if "rewrite" in f:
            name, args, line = f["rewrite"]  # type: ignore[misc]
            if name not in REWRITE_ACTIONS:
                raise HchError(f"rule {rid.value}: unknown rewrite action '{name}' "
                               f"(known: {', '.join(sorted(REWRITE_ACTIONS))})", self.path, line)
            lo, hi = REWRITE_ACTIONS[name]
            if not lo <= len(args) <= hi:
                raise HchError(f"rule {rid.value}: rewrite '{name}' takes {lo}"
                               f"{'' if lo == hi else '-' + str(hi)} argument(s)", self.path, line)
            rewrite = (name, args)
        enabled = str(f.get("enabled", "true")).lower() != "false"
        return Rule(id=rid.value, context=ctx, title=str(f["title"]), severity=sev, scope=scope,
                    message=str(f["message"]), conds=f["match"], cwe=cwe,  # type: ignore[arg-type]
                    fix=str(f.get("fix", "")), rewrite=rewrite, enabled=enabled, line=rid.line,
                    source=self.path)


def load_rules(path: str | Path) -> RuleTable:
    """Parse and validate a .hch file into a rule table."""
    p = Path(path)
    if not p.exists():
        raise HchError("rule file not found", str(p), 0)
    text = p.read_text(encoding="utf-8")
    return parse_rules(text, str(p))


def parse_rules(text: str, path: str = "<rules>") -> RuleTable:
    contexts = _Parser(tokenize(text, path), path).parse()
    seen: dict[str, Rule] = {}
    from .conditions import validate_conditions  # late import: avoids a cycle

    for rules in contexts.values():
        for r in rules:
            if r.id in seen:
                raise HchError(f"duplicate rule id '{r.id}' (first defined on line {seen[r.id].line})",
                               path, r.line)
            seen[r.id] = r
            try:
                r.compiled = validate_conditions(r)
            except ValueError as exc:
                raise HchError(f"rule {r.id}: {exc}", path, r.line) from None
    return RuleTable(path, contexts)
