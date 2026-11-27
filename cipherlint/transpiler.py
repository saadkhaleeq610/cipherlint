"""Safe-Fix transpiler: rewrites flagged AST nodes into safe equivalents.

The transpiler never touches the original project. It writes

    <out>/fixed/<relative path>   a full mirror of the project in which the
                                  affected files carry the rewrites, and
    <out>/output.cpp              a single-translation-unit ("unity") file
                                  that concatenates the fixed sources, ready
                                  for g++.

Rewrites are computed as byte-range edits from the AST spans exported by the
C++ front-end, so the rest of the code keeps its exact formatting. Each
rewrite is driven by the `rewrite:` field of the matching .hch rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .conditions import FORMAT_INDEX, Site
from .engine import Finding
from .graph import ProjectGraph
from .ingest import Workspace
from .ir import FileIR, attr, base_name, has, idents_in, kids, unwrap, walk, walk_no_lambda

PRELUDE = r"""// ===== CipherLint Safe-Fix runtime (generated) =====
#ifndef CIPHERLINT_SAFE_PRELUDE
#define CIPHERLINT_SAFE_PRELUDE
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
// bounded replacements for strcpy/strcat/gets/sprintf (destination must be an array)
// strcpy fails closed: input that does not fit stops the program instead of being cut short.
template <std::size_t N>
inline char* cl_safe_strcpy(char (&dst)[N], const char* src) {
    if (!src) src = "";
    const std::size_t len = std::strlen(src);
    if (len >= N) {
        std::fprintf(stderr, "CipherLint: input of %zu bytes does not fit in a %zu-byte buffer; "
                             "stopping instead of overflowing\n", len, N);
        std::exit(EXIT_FAILURE);
    }
    std::memcpy(dst, src, len + 1);
    return dst;
}
template <std::size_t N>
inline char* cl_safe_strcat(char (&dst)[N], const char* src) {
    std::size_t used = 0;
    while (used < N && dst[used] != '\0') ++used;
    if (used + 1 < N) std::snprintf(dst + used, N - used, "%s", src ? src : "");
    return dst;
}
template <std::size_t N>
inline char* cl_safe_gets(char (&dst)[N]) {
    if (!std::fgets(dst, (int)N, stdin)) { dst[0] = '\0'; return nullptr; }
    dst[std::strcspn(dst, "\r\n")] = '\0';
    return dst;
}
template <std::size_t N, typename... Args>
inline int cl_safe_sprintf(char (&dst)[N], const char* fmt, Args... args) {
    return std::snprintf(dst, N, fmt, args...);
}
// shell commands: refuse metacharacters that allow command chaining/injection
inline bool cl_shell_is_safe(const char* cmd) {
    if (!cmd) return false;
    for (const char* p = cmd; *p; ++p)
        if (std::strchr(";&|`$<>\\\n\r!*?(){}[]'\"%^", *p)) return false;
    return true;
}
inline int cl_safe_system(const char* cmd) {
    if (!cl_shell_is_safe(cmd)) {
        std::fprintf(stderr, "CipherLint: blocked unsafe shell command\n");
        return -1;
    }
    return std::system(cmd);
}
inline std::FILE* cl_safe_popen(const char* cmd, const char* mode) {
    if (!cl_shell_is_safe(cmd)) {
        std::fprintf(stderr, "CipherLint: blocked unsafe shell command\n");
        return nullptr;
    }
#ifdef _WIN32
    return _popen(cmd, mode);
#else
    return popen(cmd, mode);
#endif
}
inline std::FILE* cl_safe__popen(const char* cmd, const char* mode) { return cl_safe_popen(cmd, mode); }
// secrets come from the environment instead of string literals
inline const char* cl_secret(const char* name) {
    const char* v = std::getenv(name);
    return v ? v : "";
}
// abort cleanly instead of dereferencing NULL
template <typename T>
inline T* cl_require(T* p, const char* what) {
    if (!p) {
        std::fprintf(stderr, "CipherLint: %s returned NULL\n", what);
        std::exit(EXIT_FAILURE);
    }
    return p;
}
// overflow-checked size arithmetic
inline std::size_t cl_checked_mul(std::size_t a, std::size_t b) {
    if (b != 0 && a > SIZE_MAX / b) {
        std::fprintf(stderr, "CipherLint: integer overflow in size computation\n");
        std::exit(EXIT_FAILURE);
    }
    return a * b;
}
// paths: reject absolute paths and '..' components
inline bool cl_path_is_safe(const char* p) {
    if (!p || !*p) return false;
    if (p[0] == '/' || p[0] == '\\') return false;
    if (std::isalpha((unsigned char)p[0]) && p[1] == ':') return false;
    for (const char* s = p; *s; ++s)
        if (s[0] == '.' && s[1] == '.') return false;
    return true;
}
inline const char* cl_safe_path(const char* p) {
    if (cl_path_is_safe(p)) return p;
    std::fprintf(stderr, "CipherLint: rejected unsafe path\n");
    return "";
}
inline std::string cl_safe_path(const std::string& p) {
    if (cl_path_is_safe(p.c_str())) return p;
    std::fprintf(stderr, "CipherLint: rejected unsafe path\n");
    return std::string();
}
#endif  // CIPHERLINT_SAFE_PRELUDE
// ===== end of CipherLint Safe-Fix runtime =====
"""

AVAILABLE_WRAPPERS = {"cl_safe_strcpy", "cl_safe_strcat", "cl_safe_gets", "cl_safe_sprintf",
                      "cl_safe_system", "cl_safe_popen", "cl_safe__popen"}
NEEDS_ARRAY = {"cl_safe_strcpy", "cl_safe_strcat", "cl_safe_gets", "cl_safe_sprintf"}
# Wrappers whose behaviour differs from the original call; the difference is stated in the
# Safe-Fix record and in the comment written next to the rewritten line.
BEHAVIOUR_CHANGE = {
    "cl_safe_strcpy": "behaviour change: input too long for the buffer now stops the program with an error",
}
SOURCE_EXTENSIONS = (".cpp", ".cc", ".cxx")


class ManualFix(Exception):
    """The rewrite cannot be applied automatically."""


@dataclass
class Edit:
    start: int
    end: int
    text: str
    order: int = 1     # tie-break at equal offsets: lower first
    span: int = 0      # size of the construct the edit belongs to


@dataclass
class FixRecord:
    file: str
    line: int
    rule: str
    action: str
    status: str        # applied | manual
    note: str


@dataclass
class TranspileResult:
    fixed_dir: Path
    output_cpp: Path
    changed_files: list[str] = field(default_factory=list)
    records: list[FixRecord] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    @property
    def applied(self) -> int:
        return sum(1 for r in self.records if r.status == "applied")

    @property
    def manual(self) -> int:
        return sum(1 for r in self.records if r.status == "manual")


class Transpiler:
    def __init__(self, ws: Workspace, graph: ProjectGraph, findings: list[Finding], out_dir: Path):
        self.ws = ws
        self.graph = graph
        self.findings = findings
        self.out_dir = out_dir
        self.edits: dict[str, list[Edit]] = {}
        self.notes: dict[str, dict[int, list[str]]] = {}

    # ------------------------------------------------------------- driver
    def run(self) -> TranspileResult:
        fixed = self.out_dir / "fixed"
        result = TranspileResult(fixed, self.out_dir / "output.cpp")
        for fd in self.findings:
            statuses = []
            for rule, site in fd.rewrites:
                action, args = rule.rewrite  # type: ignore[misc]
                handler = getattr(self, f"_rw_{action}")
                try:
                    edits = handler(site, *args)
                    self._commit(site.file, edits)
                    statuses.append("applied")
                    change = self._behaviour_change(action, args, site)
                    self._note(site.file, site.line,
                               f"Safe-Fix {rule.id}: {action}" + (f" ({change})" if change else ""))
                    desc = self._describe(action, args, site)
                    result.records.append(FixRecord(fd.file, fd.line, rule.id, action, "applied",
                                                    f"{desc}; {change}" if change else desc))
                except ManualFix as exc:
                    statuses.append("manual")
                    self._note(site.file, site.line, f"manual review {rule.id}: {exc}")
                    result.records.append(FixRecord(fd.file, fd.line, rule.id, action, "manual", str(exc)))
            if statuses:
                fd.fix_status = "applied" if "applied" in statuses else "manual review"

        fixed.mkdir(parents=True, exist_ok=True)
        texts: dict[str, bytes] = {}
        for src in self.ws.files:
            rel = self.ws.rel(src)
            fir = self.graph.files.get(rel)
            data = fir.src if fir else src.read_bytes()
            if fir and (self.edits.get(rel) or self.notes.get(rel)):
                data = self._apply(fir)
                result.changed_files.append(rel)
            dest = fixed / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            texts[rel] = data
        result.sources = self._unity_order([r for r in texts if r.lower().endswith(SOURCE_EXTENSIONS)])
        self._write_unity(result, texts)
        return result

    @staticmethod
    def _behaviour_change(action: str, args: list[str], site: Site) -> str:
        if action == "rename" and args:
            return BEHAVIOUR_CHANGE.get(args[0].replace("$", site.callee), "")
        return ""

    @staticmethod
    def _describe(action: str, args: list[str], site: Site) -> str:
        if action == "rename":
            return f"{site.callee}() -> {args[0].replace('$', site.callee)}()"
        return {
            "format_literal": 'format string moved into a "%s" argument',
            "bound_format": "added field widths to %s conversions",
            "env_secret": f"literal replaced by cl_secret(\"{_env_name(site)}\")",
            "null_check": f"{site.data.get('alloc_callee', 'allocation')}() result wrapped in cl_require()",
            "checked_mul": "size multiplication replaced by cl_checked_mul()",
            "wrap_arg": f"argument wrapped in {args[1] if len(args) > 1 else ''}()",
            "add_release": f"inserted {site.data.get('release', 'free')}({site.name}) before every return",
        }.get(action, action)

    def _commit(self, f: FileIR, edits: list[Edit]) -> None:
        current = self.edits.setdefault(f.rel, [])
        replacements = [e for e in current if e.end > e.start]
        for e in edits:
            for r in replacements:
                overlap = e.start < r.end and r.start < e.end if e.end > e.start else r.start < e.start < r.end
                if overlap and not (e.start == r.start and e.end == r.end and e.text == r.text):
                    raise ManualFix("conflicts with another rewrite on the same code")
        for e in edits:
            if not any(x.start == e.start and x.end == e.end and x.text == e.text for x in current):
                current.append(e)

    def _note(self, f: FileIR, line: int, text: str) -> None:
        self.notes.setdefault(f.rel, {}).setdefault(line, [])
        if text not in self.notes[f.rel][line]:
            self.notes[f.rel][line].append(text)

    def _apply(self, f: FileIR) -> bytes:
        src = f.src
        edits = list(self.edits.get(f.rel, []))
        # end-of-line comments documenting each rewrite
        for line, texts in self.notes.get(f.rel, {}).items():
            if line <= 0:
                continue
            raw = f.line_text(line)
            if raw.rstrip().endswith("\\"):
                continue
            off = f.offset(line, 1) + len(raw.encode("utf-8", "replace"))
            edits.append(Edit(off, off, "  // [CipherLint] " + "; ".join(texts), order=9))
        if any("cl_" in e.text for e in edits):
            off = 0
            m = re.match(rb"(\xef\xbb\xbf)?(\s*#\s*pragma\s+once[^\n]*\n)", src)
            if m:
                off = m.end()
            edits.append(Edit(off, off, PRELUDE, order=-1))
        # at one offset: prelude, closers (innermost first), openers (outermost first), comments
        edits.sort(key=lambda e: (e.start, e.order, -e.span if e.order == 1 else e.span))
        out = bytearray()
        cur = 0
        for e in edits:
            if e.start < cur:
                continue
            out += src[cur:e.start]
            out += e.text.encode("utf-8")
            cur = max(cur, e.end)
        out += src[cur:]
        return bytes(out)

    def _unity_order(self, sources: list[str]) -> list[str]:
        mains = {fn.file.rel for name in ("main", "wmain", "WinMain") for fn in self.graph.defs.get(name, [])}
        return sorted(sources, key=lambda r: (r in mains, r))

    def _write_unity(self, result: TranspileResult, texts: dict[str, bytes]) -> None:
        parts = [b"// output.cpp -- generated by CipherLint Safe-Fix transpiler.\n",
                 b"// Single-translation-unit build of the remediated project; the per-file\n",
                 b"// fixed copies live in fixed/. Original sources are never modified.\n"]
        for rel in result.sources:
            parts.append(f"\n// ===== begin {rel} =====\n#line 1 \"fixed/{rel}\"\n".encode())
            data = texts[rel]
            if data.startswith(b"\xef\xbb\xbf"):
                data = data[3:]
            parts.append(data)
            if not data.endswith(b"\n"):
                parts.append(b"\n")
            parts.append(f"// ===== end {rel} =====\n".encode())
        result.output_cpp.write_bytes(b"".join(parts))

    # --------------------------------------------------------- helpers
    @staticmethod
    def _span(f: FileIR, n: dict) -> tuple[int, int]:
        return f.span(n)

    def _array_arg(self, site: Site, index: int) -> bool:
        if index >= len(site.args):
            return False
        a = unwrap(site.args[index])
        if not a or a.get("kind") != "Ident":
            return False
        sym = site.file.find_symbol(base_name(a.get("name", "")), site.func, kinds=("variable",))
        return bool(sym and sym.get("array"))

    # --------------------------------------------------------- actions
    def _rw_rename(self, site: Site, new_name: str) -> list[Edit]:
        if site.kind != "call" or site.ctx is None or site.ctx.pseudo:
            raise ManualFix("rename applies to direct calls only")
        new = new_name.replace("$", site.callee)
        if new.startswith("cl_safe_") and new not in AVAILABLE_WRAPPERS:
            raise ManualFix(f"no bounded wrapper is available for {site.callee}()")
        if new in NEEDS_ARRAY and not self._array_arg(site, 0):
            raise ManualFix("destination is not a fixed-size array, so its size is unknown")
        callee_node = kids(site.node)[0]
        if callee_node.get("kind") != "Ident":
            raise ManualFix("callee is not a plain function name")
        a, b = self._span(site.file, callee_node)
        return [Edit(a, b, new)]

    def _rw_format_literal(self, site: Site) -> list[Edit]:
        idx = FORMAT_INDEX.get(site.callee)
        if idx is None or idx >= len(site.args):
            raise ManualFix("format argument not found")
        if site.callee.startswith("v"):
            raise ManualFix("va_list formatting functions need a manual fix")
        if len(site.args) > idx + 1:
            raise ManualFix("non-literal format is used with extra arguments")
        a, _ = self._span(site.file, site.args[idx])
        return [Edit(a, a, '"%s", ')]

    def _rw_bound_format(self, site: Site) -> list[Edit]:
        idx = FORMAT_INDEX.get(site.callee)
        if idx is None or idx >= len(site.args):
            raise ManualFix("format argument not found")
        lit = unwrap(site.args[idx])
        if lit.get("kind") != "Literal" or has(lit, "pieces") or has(lit, "has_macro") or has(lit, "raw"):
            raise ManualFix("format string is not a single plain literal")
        text = site.file.text(lit)
        q = text.find('"')
        body = text[q + 1:-1]
        out, i, conv = [], 0, 0
        changed = False
        while i < len(body):
            ch = body[i]
            if ch != "%":
                out.append(ch)
                i += 1
                continue
            if body.startswith("%%", i):
                out.append("%%")
                i += 2
                continue
            m = re.match(r"%(\*)?(\d+)?(hh|h|ll|l|L|z|j|t)?(\[\^?\]?[^\]]*\]|[a-zA-Z])", body[i:])
            if not m:
                out.append(ch)
                i += 1
                continue
            suppressed, width, _len, spec = m.groups()
            token = m.group(0)
            if not suppressed:
                arg_index = idx + 1 + conv
                conv += 1
                if (spec == "s" or spec.startswith("[")) and not width:
                    a = unwrap(site.args[arg_index]) if arg_index < len(site.args) else None
                    size = None
                    if a and a.get("kind") == "Ident":
                        size = site.file.array_size(base_name(a.get("name", "")), site.func,
                                                    {**self.graph.macros, **site.file.macros})
                    if not size or size < 2:
                        raise ManualFix("destination size of a %s conversion is unknown")
                    token = "%" + str(size - 1) + token[1:]
                    changed = True
            out.append(token)
            i += len(m.group(0))
        if not changed:
            raise ManualFix("no unbounded conversion found")
        a, b = self._span(site.file, lit)
        return [Edit(a, b, text[:q + 1] + "".join(out) + '"')]

    def _rw_env_secret(self, site: Site) -> list[Edit]:
        role = site.data.get("role")
        lit = site.data.get("literal_node")
        if role == "macro" or lit is None:
            raise ManualFix("credential is a macro; move it to the environment by hand")
        env = _env_name(site)
        f = site.file
        replacement = f'cl_secret("{env}")'
        if role == "decl":
            n = site.node
            ty = n.get("type", "")
            if has(n, "array"):
                raise ManualFix("array initialised from a literal; copy the secret at run time instead")
            if attr(n, "pointer"):
                if "const" not in ty:
                    replacement = f"const_cast<char*>({replacement})"
            elif "string" not in ty:
                raise ManualFix(f"unsupported type '{ty}' for a secret")
            if has(n, "constexpr"):
                raise ManualFix("constexpr variable cannot be loaded at run time")
        elif role == "compare" and site.node.get("kind") == "Binary":
            sym = f.find_symbol(site.name, site.func)
            if not sym or "string" not in sym.get("type", ""):
                raise ManualFix("comparison of a char pointer with ==; use strcmp() and a runtime secret")
        a, b = self._span(f, lit)
        return [Edit(a, b, replacement)]

    def _rw_null_check(self, site: Site) -> list[Edit]:
        expr = site.data.get("alloc_expr")
        if expr is None:
            raise ManualFix("allocation expression not found")
        if has(expr, "paren"):
            raise ManualFix("allocation is parenthesised")
        a, b = self._span(site.file, expr)
        what = site.data.get("alloc_callee", "allocation").replace('"', "")
        return [Edit(a, a, "cl_require(", order=1, span=b - a),
                Edit(b, b, f', "{what}()")', order=0, span=b - a)]

    def _rw_checked_mul(self, site: Site) -> list[Edit]:
        f = site.file
        for arg in site.args:
            for n in walk(arg):
                if n.get("kind") != "Binary" or n.get("name") != "*" or len(kids(n)) != 2:
                    continue
                left, right = kids(n)
                if has(left, "paren") or has(right, "paren") or has(n, "paren"):
                    continue
                a, b = f.span(n)
                le, rs = f.span(left)[1], f.span(right)[0]
                star = f.src.find(b"*", le, rs)
                if star < 0:
                    continue
                gap = f.src[le:star]
                cut = le if gap.strip() == b"" else star
                return [Edit(a, a, "cl_checked_mul(", order=1, span=b - a),
                        Edit(cut, star + 1, ","),
                        Edit(b, b, ")", order=0, span=b - a)]
        raise ManualFix("no rewritable multiplication found in the size expression")

    def _rw_wrap_arg(self, site: Site, index: str, func: str) -> list[Edit]:
        try:
            i = int(index)
        except ValueError:
            raise ManualFix("wrap_arg index must be a number") from None
        if i >= len(site.args):
            raise ManualFix("argument not present")
        a, b = self._span(site.file, site.args[i])
        return [Edit(a, a, f"{func}(", order=1, span=b - a), Edit(b, b, ")", order=0, span=b - a)]

    def _rw_add_release(self, site: Site) -> list[Edit]:
        fn = site.func
        stmt = site.data.get("stmt")
        var = site.data.get("var")
        if fn is None or fn.body is None or stmt is None or fn.body.get("kind") != "Block":
            raise ManualFix("function body not available")
        if not any(c is stmt for c in kids(fn.body)):
            raise ManualFix("allocation happens inside a nested block; release it by hand")
        release = site.data.get("release", "free")
        rel_stmt = {"free": f"free({var});", "delete": f"delete {var};",
                    "delete[]": f"delete[] {var};"}[release]
        f = site.file
        after = f.span(stmt)[1]
        edits: list[Edit] = []
        for n in walk_no_lambda(fn.body):
            if n.get("kind") != "Return":
                continue
            ra, rb = f.span(n)
            if ra < after:
                continue
            ch = kids(n)
            if ch and var in idents_in(ch[0]):
                if ch[0].get("kind") == "InitList":
                    raise ManualFix("return value uses the pointer; release it by hand")
                ea, eb = f.span(ch[0])
                if has(ch[0], "paren"):
                    raise ManualFix("parenthesised return value uses the pointer")
                edits += [Edit(ra, ea, "{ auto cl_ret_ = "), Edit(eb, rb, f"; {rel_stmt} return cl_ret_; }}")]
            else:
                edits += [Edit(ra, ra, "{ " + rel_stmt + " ", order=1, span=rb - ra),
                          Edit(rb, rb, " }", order=0, span=rb - ra)]
        body_kids = kids(fn.body)
        if not body_kids or body_kids[-1].get("kind") != "Return":
            ba, bb = f.span(fn.body)
            close = bb - 1
            line_start = f.src.rfind(b"\n", 0, close) + 1
            if f.src[line_start:close].strip() == b"":
                indent = _indent_of(f, stmt)
                edits.append(Edit(line_start, line_start, f"{indent}{rel_stmt}\n", order=0))
            else:
                edits.append(Edit(close, close, f" {rel_stmt} ", order=0))
        return edits


def _env_name(site: Site) -> str:
    name = re.sub(r"[^A-Za-z0-9]+", "_", site.name or "SECRET").strip("_").upper() or "SECRET"
    if site.data.get("role") == "compare":
        name = "EXPECTED_" + name
    return name


def _indent_of(f: FileIR, n: dict) -> str:
    line = f.line_text(n.get("line", 0))
    return line[: len(line) - len(line.lstrip())]
