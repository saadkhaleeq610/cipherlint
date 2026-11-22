"""In-memory view of one file's JSON IR (produced by the C++ front-end).

`FileIR` wraps the JSON record, gives byte-accurate access to source text for
any AST node, and pre-indexes the AST into the lists the rule conditions
need (call sites, declarations, loops, conditions, functions).
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))

LOOP_KINDS = {"For", "While", "DoWhile", "ForRange"}
STMT_KINDS = {"ExprStmt", "DeclStmt", "If", "While", "DoWhile", "For", "ForRange", "Switch",
              "Return", "Break", "Continue", "Goto", "Try", "Block", "Empty", "Case",
              "Default", "Label"}
MALLOC_FAMILY = {"malloc", "calloc", "realloc", "strdup", "strndup", "aligned_alloc", "_strdup",
                 "wcsdup", "_wcsdup", "reallocarray"}


def kids(n: dict | None) -> list:
    return n.get("children", []) if n else []


def attr(n: dict | None, key: str, default: str = "") -> str:
    if not n:
        return default
    return n.get("attrs", {}).get(key, default)


def has(n: dict | None, key: str) -> bool:
    return bool(n) and key in n.get("attrs", {})


def base_name(name: str) -> str:
    name = re.sub(r"<.*>", "", name or "")
    return name.rsplit("::", 1)[-1]


def call_args(call: dict) -> list:
    return kids(call)[1:]


def callee(call: dict) -> str:
    return base_name(call.get("name", ""))


def unwrap(n: dict | None) -> dict | None:
    """Strip casts so `(char*)malloc(n)` yields the malloc call."""
    while n and n.get("kind") == "Cast" and kids(n):
        n = kids(n)[-1]
    return n


def walk(n: dict) -> Iterator[dict]:
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        ch = cur.get("children")
        if ch:
            stack.extend(reversed(ch))


def walk_no_lambda(n: dict) -> Iterator[dict]:
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        if cur.get("kind") == "Lambda" and cur is not n:
            continue
        ch = cur.get("children")
        if ch:
            stack.extend(reversed(ch))


def idents_in(n: dict | None) -> set[str]:
    """Names of all identifiers read in a subtree (base names)."""
    out: set[str] = set()
    if not n:
        return out
    for x in walk(n):
        if x.get("kind") == "Ident":
            out.add(base_name(x.get("name", "")))
    return out


def is_string_literal(n: dict | None) -> bool:
    n = unwrap(n)
    return bool(n) and n.get("kind") == "Literal" and attr(n, "lit") == "string"


def is_literal(n: dict | None) -> bool:
    n = unwrap(n)
    return bool(n) and n.get("kind") == "Literal"


def pos(n: dict) -> tuple[int, int]:
    return (n.get("line", 0), n.get("col", 0))


def end_pos(n: dict) -> tuple[int, int]:
    return (n.get("end_line", 0), n.get("end_col", 0))


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", "\"": "\"", "'": "'",
            "a": "\a", "b": "\b", "f": "\f", "v": "\v", "?": "?"}


def decode_c_string(raw: str) -> str:
    out, i = [], 0
    while i < len(raw):
        c = raw[i]
        if c == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == "x":
                m = re.match(r"[0-9a-fA-F]+", raw[i + 2:])
                if m:
                    out.append(chr(int(m.group(0), 16) & 0xFF))
                    i += 2 + len(m.group(0))
                    continue
            if nxt in "01234567":
                m = re.match(r"[0-7]{1,3}", raw[i + 1:])
                out.append(chr(int(m.group(0), 8)))
                i += 1 + len(m.group(0))
                continue
            out.append(_ESCAPES.get(nxt, nxt))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def parse_int(text: str) -> int | None:
    t = (text or "").strip().rstrip("uUlLzZ").replace("'", "")
    try:
        return int(t, 0)
    except ValueError:
        if re.fullmatch(r"0[0-7]+", t):
            return int(t, 8)
        return None


@dataclass(eq=False)
class FuncInfo:
    node: dict
    file: "FileIR"
    name: str
    body: dict | None
    params: list[dict]
    line: int
    end_line: int

    @property
    def base(self) -> str:
        return base_name(self.name)

    @property
    def param_names(self) -> list[str]:
        return [p.get("name", "") for p in self.params]

    @property
    def is_method(self) -> bool:
        return has(self.node, "method")

    @property
    def is_static(self) -> bool:
        return has(self.node, "static")

    @property
    def return_type(self) -> str:
        return self.node.get("type", "")

    @property
    def variadic(self) -> bool:
        return has(self.node, "variadic")

    @property
    def min_params(self) -> int:
        return sum(1 for p in self.params if not has(p, "default"))

    def accepts(self, argc: int) -> bool:
        if argc < self.min_params:
            return False
        return self.variadic or argc <= len(self.params)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"FuncInfo({self.file.rel}:{self.name}@{self.line})"


@dataclass(eq=False)
class NodeCtx:
    """An AST node together with where it occurs."""
    node: dict
    file: "FileIR"
    func: FuncInfo | None
    loop_depth: int
    ancestors: tuple
    stmt: dict | None = None
    callee: str = ""          # for call sites (incl. pseudo calls)
    args: list = field(default_factory=list)
    pseudo: str = ""          # "", "new", "new[]", "ctor"

    @property
    def line(self) -> int:
        return self.node.get("line", 0)

    @property
    def col(self) -> int:
        return self.node.get("col", 0)


class FileIR:
    def __init__(self, data: dict, path: Path, rel: str):
        self.data = data
        self.path = path
        self.rel = rel.replace("\\", "/")
        self.kind = data.get("file_type", "source")
        self.ast: dict = data.get("ast", {"kind": "TranslationUnit"})
        self.tokens: list = data.get("tokens", [])
        self.includes: list = data.get("includes", [])
        self.macros: dict[str, dict] = {m["name"]: m for m in data.get("macros", []) if m.get("name")}
        self.function_summaries: list = data.get("functions", [])
        self.symbols: list = data.get("symbols", [])
        self.unresolved: list = data.get("unresolved", [])
        self.uninitialized: list = data.get("uninitialized_uses", [])
        self.errors: list = data.get("errors", [])
        self.records: list = data.get("records", [])
        self.advanced = bool(data.get("uses_advanced_cpp"))
        try:
            self.src = path.read_bytes()
        except OSError:
            self.src = b""
        self._line_starts = [0]
        for i, b in enumerate(self.src):
            if b == 0x0A:
                self._line_starts.append(i + 1)
        if self.src.startswith(b"\xef\xbb\xbf"):
            self._bom = 3
        else:
            self._bom = 0
        self.funcs: list[FuncInfo] = []
        self.calls: list[NodeCtx] = []
        self.decls: list[NodeCtx] = []
        self.assigns: list[NodeCtx] = []
        self.loops: list[NodeCtx] = []
        self.conditions: list[NodeCtx] = []   # node = the condition expression; stmt = owner
        self.comparisons: list[NodeCtx] = []
        self.blocks: list[NodeCtx] = []
        self.controls: list[NodeCtx] = []     # If/While/For/... statements
        self._index()

    # ------------------------------------------------------------------ text
    def offset(self, line: int, col: int) -> int:
        if line <= 0:
            return 0
        if line > len(self._line_starts):
            return len(self.src)
        base = self._line_starts[line - 1] + (self._bom if line == 1 else 0)
        return min(len(self.src), base + max(col, 1) - 1)

    def span(self, n: dict) -> tuple[int, int]:
        return self.offset(n.get("line", 0), n.get("col", 0)), \
            self.offset(n.get("end_line", 0), n.get("end_col", 0))

    def text(self, n: dict | None) -> str:
        if not n:
            return ""
        a, b = self.span(n)
        return self.src[a:b].decode("utf-8", "replace")

    def line_text(self, line: int) -> str:
        if line <= 0 or line > len(self._line_starts):
            return ""
        a = self._line_starts[line - 1]
        b = self._line_starts[line] if line < len(self._line_starts) else len(self.src)
        return self.src[a:b].decode("utf-8", "replace").rstrip("\r\n")

    # ----------------------------------------------------------------- symbols
    def find_symbol(self, name: str, func: FuncInfo | None, kinds=("variable", "parameter")) -> dict | None:
        best = None
        for s in self.symbols:
            if s.get("name") != name or s.get("kind") not in kinds:
                continue
            if func is not None and s.get("function") == func.name:
                return s
            if s.get("scope") == "global" and best is None:
                best = s
        return best

    def array_size(self, name: str, func: FuncInfo | None, macros: dict | None = None) -> int | None:
        sym = self.find_symbol(name, func, kinds=("variable",))
        if not sym or not sym.get("array"):
            return None
        return resolve_int(sym.get("array_size", ""), macros if macros is not None else self.macros)

    # ------------------------------------------------------------------ index
    def _index(self) -> None:
        self._visit(self.ast, None, 0, [], None)

    def _visit(self, n: dict, func: FuncInfo | None, loops: int, anc: list, stmt: dict | None) -> None:
        kind = n.get("kind", "")
        ch = n.get("children", [])
        if kind == "Function":
            body = next((c for c in ch if c.get("kind") in ("Block", "Try")), None)
            params = next((c.get("children", []) for c in ch if c.get("kind") == "Params"), [])
            if body is not None:
                func = FuncInfo(n, self, n.get("name", ""), body, params, n.get("line", 0),
                                n.get("end_line", 0))
                self.funcs.append(func)
            loops = 0
        if kind in STMT_KINDS or kind == "VarDecl":
            stmt = n if kind != "VarDecl" or stmt is None else stmt
        if kind == "Call":
            self.calls.append(NodeCtx(n, self, func, loops, tuple(anc), stmt, callee(n), call_args(n)))
        elif kind == "New":
            ps = "new[]" if has(n, "array") else "new"
            self.calls.append(NodeCtx(n, self, func, loops, tuple(anc), stmt, ps, list(ch), ps))
        elif kind == "VarDecl":
            self.decls.append(NodeCtx(n, self, func, loops, tuple(anc), stmt))
            if attr(n, "init") == "ctor":
                ty = base_name(re.sub(r"\b(const|volatile|struct|class)\b", "", n.get("type", "")).strip())
                self.calls.append(NodeCtx(n, self, func, loops, tuple(anc), stmt, ty, list(ch), "ctor"))
        elif kind == "Assign":
            self.assigns.append(NodeCtx(n, self, func, loops, tuple(anc), stmt))
        elif kind == "Binary" and n.get("name") in ("==", "!="):
            self.comparisons.append(NodeCtx(n, self, func, loops, tuple(anc), stmt))
        elif kind == "Block":
            self.blocks.append(NodeCtx(n, self, func, loops, tuple(anc), stmt))

        cond_index = None
        if kind in ("If", "While", "Switch"):
            cond_index = 0
        elif kind == "DoWhile":
            cond_index = 1
        elif kind == "For":
            cond_index = 1
        if kind in ("If", "While", "DoWhile", "For", "ForRange", "Switch"):
            self.controls.append(NodeCtx(n, self, func, loops, tuple(anc), stmt))
        if cond_index is not None and len(ch) > cond_index and ch[cond_index].get("kind") != "Empty":
            self.conditions.append(NodeCtx(ch[cond_index], self, func, loops, tuple(anc + [n]), n))
        if kind == "Ternary" and ch:
            self.conditions.append(NodeCtx(ch[0], self, func, loops, tuple(anc + [n]), stmt))
        if kind in LOOP_KINDS:
            self.loops.append(NodeCtx(n, self, func, loops, tuple(anc), stmt))

        anc.append(n)
        for i, c in enumerate(ch):
            inner_loops = loops
            # Parts evaluated on every iteration count as "inside the loop".
            if kind in ("While", "DoWhile") or (kind == "For" and i >= 1) or \
                    (kind == "ForRange" and i == 2):
                inner_loops = loops + 1
            self._visit(c, func, inner_loops, anc, stmt)
        anc.pop()


def resolve_int(text: str, macros: dict, depth: int = 0) -> int | None:
    text = (text or "").strip()
    if not text or depth > 8:
        return None
    v = parse_int(text)
    if v is not None:
        return v
    if text.startswith("(") and text.endswith(")"):
        return resolve_int(text[1:-1], macros, depth + 1)
    m = macros.get(text)
    if m is not None:
        value = m.get("value", "") if isinstance(m, dict) else str(m)
        return resolve_int(value, macros, depth + 1)
    for op in ("*", "+", "-"):
        if op in text:
            parts = text.split(op)
            vals = [resolve_int(p, macros, depth + 1) for p in parts]
            if any(v is None for v in vals):
                return None
            res = vals[0]
            for v in vals[1:]:
                res = res * v if op == "*" else res + v if op == "+" else res - v
            return res
    return None


def macro_string_value(macro: dict | None) -> str | None:
    """If a macro expands to a single string literal return its decoded value."""
    if not macro:
        return None
    v = (macro.get("value") or "").strip()
    m = re.fullmatch(r'(?:L|u8|u|U)?"((?:[^"\\]|\\.)*)"', v)
    return decode_c_string(m.group(1)) if m else None
