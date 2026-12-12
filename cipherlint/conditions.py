"""Condition primitives usable in the `match:` field of .hch rules.

Every condition can *test* a candidate site; most can also *generate* the
candidate sites themselves. A rule's match expression is a conjunction: the
first non-negated generator produces sites, every other condition filters
them (``!cond`` negates a filter).

==================  ====================================================
condition           meaning
==================  ====================================================
call(F|G|...)       a call to one of the named functions (also ``new``,
                    ``new[]`` and constructor-style declarations such as
                    ``std::ifstream f(path)``)
arg(I, KIND)        argument I (number, ``fmt``, ``any`` or ``last``) is
                    literal / nonliteral / const / nonconst / arith /
                    ident, or matches a quoted regular expression
literal("RE")       a string literal (or macro value) matching RE
named_literal("RE") a variable/macro/comparison whose name matches RE is
                    set to, or compared with, a string literal
unchecked(F|...)    pointer returned by F is dereferenced before any NULL
                    check
leak(F|...)         memory allocated by F has no matching release on the
                    function's paths and does not escape
copy_fits()         copy is provably within the destination array
unguarded("RE")     no condition/check in the enclosing function before
                    the site matches RE
includes(FILE)      the site's file includes FILE
defined_in(GLOB)    the site's file path matches GLOB
xfile_call(F|...)   call to a project function, defined in another file,
                    that forwards a non-constant argument to sink F
in_loop()           site executes inside a loop
loop_cond_call(F)   F is re-evaluated in a loop condition with a
                    loop-invariant argument
loop_invariant()    loop body recomputes an expression whose operands
                    never change inside the loop
unused_var()        variable that is never read
unused_func()       function that is never called (project has a main)
byvalue_param("RE") parameter of a matching type passed by value
syntax_error()      lexical or syntax error reported by the front-end
undeclared()        identifier that resolves nowhere in the project
uninitialized()     local variable read before any assignment
missing_return()    non-void function that can fall off its end
assign_in_cond()    '=' used as the top-level operator of a condition
missing_braces()    if/else/loop body that is not a { block }
unreachable()       statement after return/break/continue/throw
==================  ====================================================
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Iterable

from .graph import RELEASE_FUNCS, ProjectGraph
from .ir import (LOOP_KINDS, MALLOC_FAMILY, FileIR, FuncInfo, NodeCtx, attr, base_name,
                 call_args, callee, decode_c_string, end_pos, has, idents_in, is_literal,
                 is_string_literal, kids, macro_string_value, pos, resolve_int, unwrap, walk,
                 walk_no_lambda)

# printf/scanf family: index of the format-string argument
FORMAT_INDEX = {
    "printf": 0, "vprintf": 0, "wprintf": 0, "vwprintf": 0, "printw": 0, "warn": 0, "warnx": 0,
    "fprintf": 1, "vfprintf": 1, "fwprintf": 1, "vfwprintf": 1, "sprintf": 1, "vsprintf": 1,
    "dprintf": 1, "asprintf": 1, "vasprintf": 1, "syslog": 1, "err": 1, "errx": 1,
    "snprintf": 2, "vsnprintf": 2, "swprintf": 2, "_snprintf": 2,
    "scanf": 0, "vscanf": 0, "wscanf": 0, "fscanf": 1, "sscanf": 1, "vfscanf": 1, "vsscanf": 1,
    "fwscanf": 1, "swscanf": 1, "scanf_s": 0, "sscanf_s": 1, "fscanf_s": 1,
}

# functions that dereference the pointer passed at the given argument positions
DEREF_ARGS = {
    "strcpy": (0, 1), "strncpy": (0, 1), "strcat": (0, 1), "strncat": (0, 1), "memcpy": (0, 1),
    "memmove": (0, 1), "memset": (0,), "strlen": (0,), "sprintf": (0,), "snprintf": (0,),
    "fgets": (0, 2), "fputs": (0, 1), "fprintf": (0,), "fscanf": (0,), "fread": (0, 3),
    "fwrite": (0, 3), "fclose": (0,), "fseek": (0,), "ftell": (0,), "fgetc": (0,), "fputc": (1,),
    "getc": (0,), "putc": (1,), "rewind": (0,), "fflush": (0,), "strcmp": (0, 1),
    "strncmp": (0, 1), "puts": (0,), "atoi": (0,), "atol": (0,), "strtol": (0,), "strchr": (0,),
    "strstr": (0, 1), "strdup": (0,), "memcmp": (0, 1), "vsprintf": (0,), "feof": (0,),
}

# library functions that never take ownership of a pointer argument
NON_OWNING = set(DEREF_ARGS) | set(FORMAT_INDEX) | {
    "memchr", "strrchr", "strtok", "strtoul", "strtod", "atof", "toupper", "tolower", "isalpha",
    "qsort", "bsearch", "fgetpos", "fsetpos", "setvbuf", "setbuf", "perror", "strcspn", "strspn",
    "strpbrk", "strerror", "wcslen", "wcscpy", "wcscat", "assert", "printf", "puts", "putchar",
    "sizeof", "strnlen", "strcasecmp", "strncasecmp", "_stricmp", "stricmp", "memcpy_s",
    "strcpy_s", "strcat_s", "write", "read", "send", "recv"}

ASSERT_FUNCS = {"assert", "ASSERT", "_ASSERT", "_ASSERTE", "Q_ASSERT", "DCHECK", "CHECK",
                "g_assert", "require", "REQUIRE", "EXPECT_TRUE", "ASSERT_TRUE"}
NORETURN_CALLS = {"exit", "_exit", "_Exit", "abort", "quick_exit", "terminate", "longjmp"}
PURE_FUNCS = {"strlen", "wcslen", "sqrt", "sqrtf", "pow", "powf", "sin", "cos", "tan", "exp",
              "log", "log10", "log2", "fabs", "abs", "labs", "floor", "ceil", "round", "atan",
              "atan2", "hypot", "cbrt", "fmod", "min", "max", "strcmp", "toupper", "tolower",
              "isalpha", "isdigit", "isspace"}

BUILTIN_NAMES = {
    "NULL", "nullptr", "true", "false", "stdin", "stdout", "stderr", "errno", "EOF", "environ",
    "optarg", "optind", "opterr", "optopt", "std", "cout", "cin", "cerr", "clog", "wcout", "wcin",
    "wcerr", "endl", "ends", "flush", "ws", "boolalpha", "noboolalpha", "hex", "dec", "oct",
    "fixed", "scientific", "left", "right", "setw", "setprecision", "setfill", "npos", "nullopt",
    "string", "__func__", "__FUNCTION__", "__PRETTY_FUNCTION__", "__FILE__", "__LINE__",
    "__DATE__", "__TIME__", "__cplusplus", "this", "size_t", "M_PI", "M_E", "INFINITY", "NAN",
    "HUGE_VAL", "va_list", "va_start", "va_end", "va_arg", "move", "forward", "begin", "end",
    "argc", "argv", "_", "self"}

STD_HEADERS = {
    "algorithm", "any", "array", "atomic", "bitset", "cassert", "cctype", "cerrno", "cfloat",
    "chrono", "cinttypes", "climits", "clocale", "cmath", "complex", "condition_variable",
    "csetjmp", "csignal", "cstdarg", "cstddef", "cstdint", "cstdio", "cstdlib", "cstring",
    "ctime", "cwchar", "cwctype", "deque", "exception", "filesystem", "forward_list", "fstream",
    "functional", "future", "initializer_list", "iomanip", "ios", "iosfwd", "iostream", "istream",
    "iterator", "limits", "list", "locale", "map", "memory", "mutex", "new", "numeric", "optional",
    "ostream", "queue", "random", "ratio", "regex", "set", "shared_mutex", "span", "sstream",
    "stack", "stdexcept", "streambuf", "string", "string_view", "system_error", "thread", "tuple",
    "type_traits", "typeinfo", "unordered_map", "unordered_set", "utility", "valarray", "variant",
    "vector", "assert.h", "ctype.h", "errno.h", "float.h", "inttypes.h", "limits.h", "locale.h",
    "math.h", "setjmp.h", "signal.h", "stdarg.h", "stdbool.h", "stddef.h", "stdint.h", "stdio.h",
    "stdlib.h", "string.h", "time.h", "wchar.h", "wctype.h", "unistd.h", "fcntl.h", "sys/types.h",
    "sys/stat.h", "strings.h", "bit", "compare", "concepts", "format", "numbers", "ranges",
    "source_location", "stop_token", "version"}

VALUE_TYPES_FOR_UNUSED = re.compile(
    r"^(?:const\s+|volatile\s+|unsigned\s+|signed\s+|long\s+|short\s+)*"
    r"(?:int|char|short|long|float|double|bool|size_t|ssize_t|u?int\d+_t|std::string|string|"
    r"std::vector<.*>|vector<.*>|unsigned|signed|wchar_t)$")


@dataclass(eq=False)
class Site:
    kind: str
    file: FileIR
    line: int
    col: int = 0
    func: FuncInfo | None = None
    node: dict | None = None
    callee: str = ""
    args: list = field(default_factory=list)
    name: str = ""
    loop_depth: int = 0
    ctx: NodeCtx | None = None
    related: list = field(default_factory=list)   # (file, line, role)
    confidence: str = "Confirmed"
    detail: str = ""
    data: dict = field(default_factory=dict)


class EvalContext:
    def __init__(self, graph: ProjectGraph, scope: str):
        self.graph = graph
        self.scope = scope
        self.files = list(graph.files.values())

    @property
    def project(self) -> bool:
        return self.scope == "project"

    def macros(self, f: FileIR) -> dict:
        if self.project:
            merged = dict(self.graph.macros)
            merged.update(f.macros)
            return merged
        return f.macros


# --------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------

def names_arg(args: list[str]) -> set[str]:
    out: set[str] = set()
    for a in args:
        for part in a.split("|"):
            part = part.strip()
            if part:
                out.add(part if part in ("new", "new[]") else base_name(part))
    return out


def string_value(n: dict | None, f: FileIR, ctx: EvalContext) -> str | None:
    """Decoded value if the expression is a string literal (or a literal macro)."""
    n = unwrap(n)
    if not n:
        return None
    if n.get("kind") == "Literal" and attr(n, "lit") == "string":
        return decode_c_string(n.get("value", ""))
    if n.get("kind") == "Ident":
        return macro_string_value(ctx.macros(f).get(n.get("name", "")))
    return None


def is_const_expr(n: dict | None, site: Site, ctx: EvalContext) -> bool:
    n = unwrap(n)
    if not n:
        return True
    k = n.get("kind")
    if k == "Literal" or k == "Sizeof":
        return True
    if k == "Ident":
        name = n.get("name", "")
        if name in ctx.macros(site.file):
            return True
        sym = site.file.find_symbol(base_name(name), site.func)
        if sym and sym.get("const") and sym.get("init_literal"):
            return True
        if sym is None and ctx.project:
            for rel, g in ctx.graph.globals.get(base_name(name), []):
                if g.get("const") and g.get("init_literal"):
                    return True
        return sym is not None and sym.get("kind") == "enumerator"
    if k in ("Binary", "Unary", "Ternary") and k != "Call":
        if n.get("name") in ("*", "&") and k == "Unary":
            return False
        return all(is_const_expr(c, site, ctx) for c in kids(n))
    return False


def has_risky_arith(n: dict | None, site: Site, ctx: EvalContext) -> bool:
    for x in walk(n) if n else ():
        if x.get("kind") == "Binary" and x.get("name") in ("*", "<<"):
            a, b = (kids(x) + [None, None])[:2]
            if not (is_const_expr(a, site, ctx) and is_const_expr(b, site, ctx)):
                return True
    return False


def site_from_ctx(kind: str, c: NodeCtx, **kw) -> Site:
    return Site(kind=kind, file=c.file, line=c.node.get("line", 0), col=c.node.get("col", 0),
                func=c.func, node=c.node, callee=c.callee, args=list(c.args),
                loop_depth=c.loop_depth, ctx=c, **kw)


def func_nodes_in_order(fn: FuncInfo) -> list[dict]:
    if fn.body is None:
        return []
    return sorted(walk_no_lambda(fn.body), key=pos)


def condition_texts_before(site: Site, limit: tuple[int, int] | None = None) -> list[str]:
    """Source text of every check (conditions, asserts) in the site's function
    that starts before the site."""
    if site.func is None:
        return []
    limit = limit or (site.line, site.col)
    texts = []
    f = site.file
    for c in f.conditions:
        if c.func is site.func and pos(c.node) < limit:
            texts.append(f.text(c.node))
    for c in f.calls:
        if c.func is site.func and pos(c.node) < limit and c.callee in ASSERT_FUNCS:
            texts.append(f.text(c.node))
    for c in f.calls:   # helper calls such as realpath(), canonical(), validate_path()
        if c.func is site.func and pos(c.node) < limit and c.node is not site.node:
            texts.append(c.callee + "(")
    return texts


def null_test_on(cond: dict, var: str) -> bool:
    """Does `cond` test pointer `var` against NULL (p, !p, p == NULL, p != 0, ...)?"""
    def is_var(n):
        n = unwrap(n)
        return bool(n) and n.get("kind") == "Ident" and base_name(n.get("name", "")) == var

    def is_null(n):
        n = unwrap(n)
        return bool(n) and ((n.get("kind") == "Literal" and n.get("value") in ("0", "nullptr")) or
                            (n.get("kind") == "Ident" and n.get("name") in ("NULL", "nullptr")))

    def check(n):
        if is_var(n):
            return True
        k, op = n.get("kind"), n.get("name")
        if k == "Unary" and op == "!" and kids(n):
            return check(kids(n)[0])
        if k == "Binary" and op in ("==", "!=") and len(kids(n)) == 2:
            a, b = kids(n)
            return (is_var(a) and is_null(b)) or (is_var(b) and is_null(a))
        if k == "Binary" and op in ("&&", "||"):
            return any(check(c) for c in kids(n))
        if k == "Assign" and kids(n) and is_var(kids(n)[0]):
            return True  # if ((p = malloc(n)) != NULL) / if (!(p = ...))
        if k == "Cast" and kids(n):
            return check(kids(n)[-1])
        return False

    return check(cond)


# --------------------------------------------------------------------------
# condition classes
# --------------------------------------------------------------------------

class Condition:
    name = ""
    min_args = 0
    max_args = 0
    generator = False
    site_kinds: tuple[str, ...] = ()

    def __init__(self, args: list[str]):
        if not self.min_args <= len(args) <= self.max_args:
            if self.min_args == self.max_args:
                raise ValueError(f"{self.name}() takes {self.min_args} argument(s), got {len(args)}")
            raise ValueError(f"{self.name}() takes {self.min_args}-{self.max_args} arguments, got {len(args)}")
        self.args = args
        self.setup()

    def setup(self) -> None:
        pass

    def compile_regex(self, pattern: str) -> re.Pattern:
        try:
            return re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"{self.name}(): invalid regular expression {pattern!r}: {exc}") from None

    def generate(self, ctx: EvalContext) -> Iterable[Site]:  # pragma: no cover - abstract
        return []

    def test(self, ctx: EvalContext, site: Site) -> bool:
        return site.kind in self.site_kinds


REGISTRY: dict[str, type[Condition]] = {}


def register(cls: type[Condition]) -> type[Condition]:
    REGISTRY[cls.name] = cls
    return cls


# Arity of C library functions whose names are reused by C++ (e.g. the
# std::remove algorithm takes 3 arguments, C remove() takes a path).
C_ARITY = {"remove": (1, 1), "unlink": (1, 1), "rename": (2, 2), "fopen": (2, 2),
           "freopen": (3, 3), "opendir": (1, 1), "system": (1, 1), "popen": (2, 2),
           "gets": (1, 1), "strcpy": (2, 2), "strcat": (2, 2), "open": (2, 3), "printf": (1, 99),
           "malloc": (1, 1), "realloc": (2, 2), "free": (1, 1), "sprintf": (2, 99)}


def is_member_call(c: NodeCtx) -> bool:
    return not c.pseudo and bool(kids(c.node)) and kids(c.node)[0].get("kind") == "Member"


@register
class Call(Condition):
    """call(f|g|.method): plain names match free-function calls (qualified
    names such as std::f included); names written with a leading '.' match
    member calls (obj.method(), ptr->method())."""
    name, min_args, max_args, generator = "call", 1, 16, True

    def setup(self):
        raw = {p.strip() for a in self.args for p in a.split("|") if p.strip()}
        self.members = {p[1:] for p in raw if p.startswith(".")}
        self.names = names_arg([p for p in raw if not p.startswith(".")])

    def matches(self, c: NodeCtx) -> bool:
        if is_member_call(c):
            return c.callee in self.members
        if c.callee not in self.names:
            return False
        lo_hi = C_ARITY.get(c.callee)
        return lo_hi is None or c.pseudo == "ctor" or lo_hi[0] <= len(c.args) <= lo_hi[1]

    def generate(self, ctx):
        for f in ctx.files:
            for c in f.calls:
                if self.matches(c):
                    yield site_from_ctx("call", c)

    def test(self, ctx, site):
        return site.kind == "call" and site.ctx is not None and self.matches(site.ctx)


@register
class Arg(Condition):
    name, min_args, max_args = "arg", 2, 2
    KINDS = {"literal", "nonliteral", "const", "nonconst", "arith", "ident", "any"}

    def setup(self):
        idx, kind = self.args
        self.index = idx.lower()
        if not (self.index.isdigit() or self.index in ("fmt", "any", "last")):
            raise ValueError("arg(): index must be a number, 'fmt', 'any' or 'last'")
        self.regex = None
        if kind.lower() in self.KINDS:
            self.kind = kind.lower()
        else:
            self.kind = "regex"
            self.regex = self.compile_regex(kind)

    def _check(self, a: dict, site: Site, ctx: EvalContext) -> bool:
        k = self.kind
        if k == "any":
            return True
        if k == "literal":
            return string_value(a, site.file, ctx) is not None or is_literal(a)
        if k == "nonliteral":
            return string_value(a, site.file, ctx) is None
        if k == "const":
            return is_const_expr(a, site, ctx)
        if k == "nonconst":
            return not is_const_expr(a, site, ctx)
        if k == "arith":
            return has_risky_arith(a, site, ctx)
        if k == "ident":
            u = unwrap(a)
            return bool(u) and u.get("kind") == "Ident"
        sv = string_value(a, site.file, ctx)
        text = sv if sv is not None else site.file.text(a)
        return bool(self.regex.search(text))  # type: ignore[union-attr]

    def test(self, ctx, site):
        if site.kind != "call":
            return False
        args = site.args
        if self.index == "any":
            return any(self._check(a, site, ctx) for a in args)
        if self.index == "last":
            return bool(args) and self._check(args[-1], site, ctx)
        if self.index == "fmt":
            i = FORMAT_INDEX.get(site.callee)
            if i is None:
                return False
        else:
            i = int(self.index)
        return i < len(args) and self._check(args[i], site, ctx)


@register
class Literal(Condition):
    name, min_args, max_args, generator = "literal", 1, 1, True

    def setup(self):
        self.regex = self.compile_regex(self.args[0])

    def generate(self, ctx):
        for f in ctx.files:
            for kind, text, line, col in f.tokens:
                if kind != "STRING":
                    continue
                m = re.match(r'^(?:L|u8|u|U)?"(.*)"$', text, re.S)
                if not m:
                    continue
                value = decode_c_string(m.group(1))
                if self.regex.search(value):
                    yield Site("literal", f, line, col, func=self._func_at(f, line),
                               data={"literal": value}, detail=f'string literal "{_short(value)}"')
            for name, mac in f.macros.items():
                value = macro_string_value(mac)
                if value is not None and self.regex.search(value):
                    yield Site("literal", f, mac.get("line", 0), 1, name=name,
                               data={"literal": value, "macro": name},
                               detail=f'macro {name} expands to "{_short(value)}"')

    @staticmethod
    def _func_at(f: FileIR, line: int) -> FuncInfo | None:
        for fn in f.funcs:
            if fn.line <= line <= fn.end_line:
                return fn
        return None

    def test(self, ctx, site):
        v = site.data.get("literal")
        return v is not None and bool(self.regex.search(v))


def _short(s: str, n: int = 40) -> str:
    s = s.replace("\n", "\\n")
    return s if len(s) <= n else s[: n - 3] + "..."


def _mask(s: str) -> str:
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + "*" * (len(s) - 4) + s[-2:]


_STRING_LITERAL = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


def mask_literals(text: str) -> str:
    """Mask the contents of every string literal in a line of code, keeping the quotes.

    Used for the code snippets of hard-coded credential findings (CWE-798), so a report never
    shows the full secret; the summary already masks it with _mask()."""
    return _STRING_LITERAL.sub(lambda m: '"' + _mask(m.group(1)) + '"', text)


@register
class NamedLiteral(Condition):
    name, min_args, max_args, generator = "named_literal", 1, 1, True
    site_kinds = ("secret",)
    COMPARE = {"strcmp", "strncmp", "strcasecmp", "strncasecmp", "_stricmp", "stricmp",
               "strcoll", "memcmp", "wcscmp", "lstrcmp", "lstrcmpi"}

    def setup(self):
        self.regex = self.compile_regex(self.args[0])

    @staticmethod
    def plausible(value: str | None) -> bool:
        # Reject messages, format strings, masks and ALL-CAPS status words ("PASSED", "NONE").
        return value is not None and len(value) >= 3 and not re.search(r"\s", value) and \
            not re.fullmatch(r"[%\w]*%[-+ #0-9.]*[a-zA-Z].*", value) and "*" * 3 not in value and \
            not re.fullmatch(r"[A-Z][A-Z_]*", value) and \
            value.lower() not in {"none", "null", "true", "false", "changeme_placeholder", "xxx"}

    def _name_of(self, n: dict | None) -> str:
        n = unwrap(n)
        if not n:
            return ""
        if n.get("kind") in ("Ident", "Member"):
            return base_name(n.get("name", ""))
        if n.get("kind") == "Call" and kids(n) and kids(n)[0].get("kind") == "Member":
            return self._name_of(kids(kids(n)[0])[0] if kids(kids(n)[0]) else None)
        return ""

    def generate(self, ctx):
        for f in ctx.files:
            for d in f.decls:
                n = d.node
                if not self.regex.search(n.get("name", "")) or not kids(n):
                    continue
                lit = unwrap(kids(n)[0])
                value = string_value(lit, f, ctx) if lit and lit.get("kind") == "Literal" else None
                if self.plausible(value):
                    yield Site("secret", f, n.get("line", 0), n.get("col", 0), func=d.func, node=n,
                               name=n.get("name", ""), ctx=d,
                               data={"literal_node": lit, "role": "decl", "value": value},
                               detail=f"'{n.get('name')}' is initialised with the literal \"{_mask(value)}\"")
            for a in f.assigns:
                lhs, rhs = (kids(a.node) + [None, None])[:2]
                nm = self._name_of(lhs)
                if nm and self.regex.search(nm) and rhs and unwrap(rhs).get("kind") == "Literal":
                    value = string_value(rhs, f, ctx)
                    if self.plausible(value):
                        yield Site("secret", f, a.line, a.col, func=a.func, node=a.node, name=nm, ctx=a,
                                   data={"literal_node": unwrap(rhs), "role": "assign", "value": value},
                                   detail=f"'{nm}' is assigned the literal \"{_mask(value)}\"")
            for name, mac in f.macros.items():
                value = macro_string_value(mac)
                if self.regex.search(name) and self.plausible(value):
                    yield Site("secret", f, mac.get("line", 0), 1, name=name,
                               data={"macro": name, "role": "macro", "value": value},
                               detail=f"macro {name} defines the literal \"{_mask(value)}\"")
            for c in f.calls:
                if c.callee in self.COMPARE and len(c.args) >= 2:
                    yield from self._compare(f, c, c.args[0], c.args[1], ctx)
                elif c.callee in ("compare", "equals") and c.args and kids(c.node) and \
                        kids(c.node)[0].get("kind") == "Member":
                    obj = kids(kids(c.node)[0])[0] if kids(kids(c.node)[0]) else None
                    yield from self._compare(f, c, obj, c.args[0], ctx)
            for c in f.comparisons:
                a, b = (kids(c.node) + [None, None])[:2]
                yield from self._compare(f, c, a, b, ctx)

    def _compare(self, f, c, a, b, ctx):
        for named, lit in ((a, b), (b, a)):
            nm = self._name_of(named)
            if not nm or not self.regex.search(nm):
                continue
            lu = unwrap(lit)
            if not lu or lu.get("kind") != "Literal":
                continue
            value = string_value(lu, f, ctx)
            if self.plausible(value):
                yield Site("secret", f, c.line, c.col, func=c.func, node=c.node, name=nm, ctx=c,
                           data={"literal_node": lu, "role": "compare", "value": value},
                           detail=f"'{nm}' is compared with the hard-coded literal \"{_mask(value)}\"")
                return

    def test(self, ctx, site):
        return site.kind == "secret" and bool(self.regex.search(site.name))


class _PointerSources:
    """Shared logic for unchecked()/leak(): local pointers assigned from an
    allocation-like call."""

    def __init__(self, names: set[str]):
        self.names = names

    def kind_of(self, expr: dict | None, f: FileIR, ctx: EvalContext) -> tuple[str, str, list] | None:
        e = unwrap(expr)
        if not e:
            return None
        if e.get("kind") == "Call":
            name = callee(e)
            if name in self.names:
                return (name, "malloc" if name in MALLOC_FAMILY else "call", [])
            if ctx.project:
                for c in f.calls:
                    if c.node is e:
                        targets, _ = ctx.graph.resolve_call(c)
                        allocs = ctx.graph.allocators()
                        for t in targets:
                            info = allocs.get(t)
                            if info and (info.kind in self.names or
                                         (info.kind == "malloc" and self.names & MALLOC_FAMILY)):
                                rel = [(t.file.rel, t.line, f"{t.base}() allocates the memory")]
                                return (t.base, info.kind, rel + info.chain[:1])
        if e.get("kind") == "New":
            k = "new[]" if has(e, "array") else "new"
            if k in self.names:
                return (k, k, [])
        return None

    def sources(self, fn: FuncInfo, ctx: EvalContext):
        """Yield (var, alloc_expr, stmt_node, callee, kind, related) for a function."""
        f = fn.file
        for d in f.decls:
            if d.func is not fn or not kids(d.node) or has(d.node, "static"):
                continue
            if not (attr(d.node, "pointer") or d.node.get("type") == "auto"):
                continue
            hit = self.kind_of(kids(d.node)[0], f, ctx)
            if hit:
                yield d.node.get("name", ""), kids(d.node)[0], d.stmt or d.node, hit[0], hit[1], hit[2], d
        for a in f.assigns:
            if a.func is not fn or len(kids(a.node)) != 2 or a.node.get("name") != "=":
                continue
            lhs, rhs = kids(a.node)
            if lhs.get("kind") != "Ident":
                continue
            hit = self.kind_of(rhs, f, ctx)
            if hit:
                var = base_name(lhs.get("name", ""))
                sym = f.find_symbol(var, fn)
                if sym is None or sym.get("function") != fn.name:
                    continue  # globals / members are owned elsewhere
                yield var, rhs, a.stmt or a.node, hit[0], hit[1], hit[2], a


def _is_var(n: dict | None, var: str) -> bool:
    n = unwrap(n)
    return bool(n) and n.get("kind") == "Ident" and base_name(n.get("name", "")) == var


@register
class Unchecked(Condition):
    name, min_args, max_args, generator = "unchecked", 1, 16, True
    site_kinds = ("unchecked",)

    def setup(self):
        self.src = _PointerSources(names_arg(self.args) - {"new", "new[]"})

    def derefs(self, fn: FuncInfo, var: str, after: tuple[int, int]):
        for n in func_nodes_in_order(fn):
            if pos(n) <= after:
                continue
            k = n.get("kind")
            ch = kids(n)
            if k == "Unary" and n.get("name") == "*" and ch and _is_var(ch[0], var):
                yield n, f"*{var}"
            elif k == "Index" and ch and _is_var(ch[0], var):
                yield n, f"{var}[...]"
            elif k == "Member" and attr(n, "op") == "->" and ch and _is_var(ch[0], var):
                yield n, f"{var}->{n.get('name')}"
            elif k == "Call" and callee(n) in DEREF_ARGS:
                args = call_args(n)
                for i in DEREF_ARGS[callee(n)]:
                    if i < len(args) and _is_var(args[i], var):
                        yield n, f"{callee(n)}({var}, ...)"
                        break

    def generate(self, ctx):
        for f in ctx.files:
            for fn in f.funcs:
                for var, expr, stmt, src_name, _kind, related, _c in self.src.sources(fn, ctx):
                    start = end_pos(expr)
                    checks = [c for c in f.conditions if c.func is fn and pos(c.node) > pos(expr)
                              and null_test_on(c.node, var)]
                    checks += [c for c in f.calls if c.func is fn and c.callee in ASSERT_FUNCS
                               and pos(c.node) > pos(expr) and any(null_test_on(a, var) for a in c.args)]
                    # if ((p = malloc(n)) == NULL) -- the allocation sits inside the check
                    inline_check = any(c.func is fn and pos(c.node) <= pos(expr) <= end_pos(c.node)
                                       and null_test_on(c.node, var) for c in f.conditions)
                    if inline_check:
                        continue
                    for deref, how in self.derefs(fn, var, start):
                        if any(pos(ch.node) < pos(deref) for ch in checks):
                            break
                        yield Site("unchecked", f, deref.get("line", 0), deref.get("col", 0), func=fn,
                                   node=deref, name=var, callee=src_name,
                                   related=[(f.rel, expr.get("line", 0), f"pointer obtained from {src_name}()")]
                                   + related,
                                   detail=f"'{var}' comes from {src_name}() (which can return NULL) and is "
                                          f"dereferenced as {how} without a NULL check",
                                   data={"var": var, "alloc_expr": expr, "alloc_callee": src_name})
                        break

    def test(self, ctx, site):
        return site.kind == "unchecked" and site.callee in self.src.names | {site.callee}


@register
class Leak(Condition):
    name, min_args, max_args, generator = "leak", 1, 16, True
    site_kinds = ("leak",)

    def setup(self):
        self.src = _PointerSources(names_arg(self.args))

    def generate(self, ctx):
        frees = ctx.graph.frees_param() if ctx.project else {}
        for f in ctx.files:
            for fn in f.funcs:
                for var, expr, stmt, src_name, kind, related, c in self.src.sources(fn, ctx):
                    verdict = self._fate(fn, var, expr, ctx, frees)
                    if verdict is None:
                        continue
                    release = {"new": "delete", "new[]": "delete[]"}.get(kind, "free")
                    yield Site("leak", f, expr.get("line", 0), expr.get("col", 0), func=fn, node=expr,
                               name=var, callee=src_name, ctx=c, confidence=verdict, related=related,
                               detail=f"memory from {src_name}() stored in '{var}' is never released "
                                      f"with {release}() before {fn.base}() returns",
                               data={"var": var, "release": release, "stmt": stmt, "kind": kind})

    def _fate(self, fn: FuncInfo, var: str, expr: dict, ctx: EvalContext, frees) -> str | None:
        """None if released/escaping; otherwise the confidence of the leak."""
        confidence = "Confirmed"
        f = fn.file
        start = pos(expr)
        for n in walk_no_lambda(fn.body):
            k = n.get("kind")
            if k == "Lambda" and var in idents_in(n):
                return None
            if k == "Delete" and kids(n) and _is_var(kids(n)[0], var):
                return None
            if k == "Return" and kids(n) and var in idents_in(kids(n)[0]):
                return None
            if k == "Assign" and len(kids(n)) == 2 and var in idents_in(kids(n)[1]) and \
                    not _is_var(kids(n)[0], var) and pos(n) >= start:
                return None   # stored elsewhere (global, struct field, out-parameter)
            if k == "VarDecl" and kids(n) and n.get("name") != var and _is_var(kids(n)[0], var):
                return None   # aliased
            if k == "InitList" and any(_is_var(x, var) for x in kids(n)):
                return None
        for c in f.calls:
            if c.func is not fn:
                continue
            idx = [i for i, a in enumerate(c.args) if _is_var(a, var)]
            if not idx:
                continue
            if c.callee in RELEASE_FUNCS or c.callee in ("realloc", "fclose") or \
                    re.search(r"(?i)free|release|destroy|dispose|delete|cleanup", c.callee):
                return None
            if c.pseudo or c.callee in NON_OWNING:
                continue
            targets, _status = ctx.graph.resolve_call(c)
            if targets:
                if any(set(idx) & frees.get(t, set()) for t in targets):
                    return None
                confidence = "Potential"
                continue
            if kids(c.node) and kids(c.node)[0].get("kind") == "Member":
                return None   # e.g. container.push_back(p): ownership transferred
            return None       # unknown external function: may take ownership
        return confidence

    def test(self, ctx, site):
        return site.kind == "leak"


@register
class CopyFits(Condition):
    name, min_args, max_args = "copy_fits", 0, 0

    def test(self, ctx, site):
        if site.kind != "call" or not site.args:
            return False
        dst = unwrap(site.args[0])
        if not dst or dst.get("kind") != "Ident":
            return False
        size = site.file.array_size(base_name(dst.get("name", "")), site.func, ctx.macros(site.file))
        if size is None:
            return False
        if site.callee in ("strcpy", "wcscpy", "lstrcpy", "lstrcpyA", "StrCpy") and len(site.args) >= 2:
            v = string_value(site.args[1], site.file, ctx)
            return v is not None and len(v.encode("utf-8")) + 1 <= size
        if site.callee in ("memcpy", "memmove") and len(site.args) >= 3:
            n = unwrap(site.args[2])
            if n.get("kind") == "Sizeof":
                inner = kids(n)[0] if kids(n) else None
                return inner is not None and _is_var(inner, dst.get("name", ""))
            v = resolve_int(site.file.text(n), ctx.macros(site.file))
            return v is not None and v <= size
        return False


@register
class Unguarded(Condition):
    name, min_args, max_args = "unguarded", 1, 1

    def setup(self):
        self.regex = self.compile_regex(self.args[0])

    def test(self, ctx, site):
        return not any(self.regex.search(t) for t in condition_texts_before(site))


@register
class Includes(Condition):
    name, min_args, max_args, generator = "includes", 1, 1, True

    def _match(self, path: str) -> bool:
        pat = self.args[0]
        return fnmatch(path, pat) or fnmatch(path.rsplit("/", 1)[-1], pat)

    def generate(self, ctx):
        for f in ctx.files:
            for inc in f.includes:
                if self._match(inc.get("path", "")):
                    yield Site("include", f, inc.get("line", 0), 1, name=inc.get("path", ""),
                               detail=f"includes <{inc.get('path')}>")

    def test(self, ctx, site):
        if site.kind == "include":
            return self._match(site.name)
        paths = [i.get("path", "") for i in site.file.includes]
        if ctx.project:
            for rel in ctx.graph.includes_closure(site.file.rel):
                paths += [rel] + [i.get("path", "") for i in ctx.graph.files[rel].includes]
        return any(self._match(p) for p in paths)


@register
class DefinedIn(Condition):
    name, min_args, max_args = "defined_in", 1, 1

    def test(self, ctx, site):
        pat = self.args[0]
        return fnmatch(site.file.rel, pat) or fnmatch(site.file.rel.rsplit("/", 1)[-1], pat)


@register
class XfileCall(Condition):
    name, min_args, max_args, generator = "xfile_call", 1, 16, True
    site_kinds = ("xfile",)

    def setup(self):
        self.sinks = frozenset(names_arg(self.args))

    def generate(self, ctx):
        if not ctx.project:
            return
        wraps = ctx.graph.wrappers(self.sinks)
        for f in ctx.files:
            visible = None
            for c in f.calls:
                if c.pseudo or c.callee in self.sinks:
                    continue
                targets, status = ctx.graph.resolve_call(c)
                for t in targets:
                    info = wraps.get(t)
                    if not info or t is c.func:
                        continue
                    for sink, w in info.items():
                        files_in_chain = {t.file.rel} | {x[0] for x in w.chain}
                        if files_in_chain == {f.rel}:
                            continue  # not cross-file
                        bad = [j for j in sorted(w.params) if j < len(c.args) and
                               not is_const_expr(c.args[j], site_from_ctx("call", c), ctx)]
                        if not bad:
                            continue
                        if visible is None:
                            visible = ctx.graph.visible_declarations(f.rel)
                        conf = "Confirmed"
                        if status == "ambiguous" or t.base not in visible:
                            conf = "Potential"
                        arg_text = f.text(c.args[bad[0]])
                        related = [(t.file.rel, t.line, f"{t.base}() defined here")] + \
                                  [(x[0], x[1], x[2]) for x in w.chain]
                        yield site_from_ctx(
                            "xfile", c, related=related, confidence=conf,
                            detail=f"{c.callee}() is defined in {t.file.rel} and forwards argument "
                                   f"'{arg_text}' to {sink}(); the argument is not a constant",
                            data={"sink": sink, "target": t})
                        break

    def test(self, ctx, site):
        return site.kind == "xfile" and site.data.get("sink") in self.sinks


@register
class InLoop(Condition):
    name, min_args, max_args = "in_loop", 0, 0

    def test(self, ctx, site):
        return site.loop_depth > 0


def modified_in(node: dict) -> set[str]:
    """Variables that may be written inside `node` (assignments, ++/--,
    address-of, arguments passed to non-pure calls, member calls)."""
    out: set[str] = set()
    for n in walk(node):
        k = n.get("kind")
        ch = kids(n)
        if k == "Assign" and ch:
            out |= {base_name(x.get("name", "")) for x in walk(ch[0]) if x.get("kind") == "Ident"}
        elif k == "Unary" and n.get("name") in ("++", "--", "&") and ch:
            out |= idents_in(ch[0])
        elif k == "Call":
            if callee(n) not in PURE_FUNCS:
                for a in call_args(n):
                    out |= idents_in(a)
                if ch and ch[0].get("kind") == "Member":
                    out |= idents_in(ch[0])
        elif k == "VarDecl":
            out.add(n.get("name", ""))
        elif k == "Binary" and n.get("name") == ">>" and len(ch) == 2:
            out |= idents_in(ch[1])
    return out


def loop_parts(loop: dict) -> tuple[list[dict], dict | None]:
    """(condition-like parts, body) of a loop node."""
    ch = kids(loop)
    k = loop.get("kind")
    if k == "For" and len(ch) == 4:
        return [ch[1], ch[2]], ch[3]
    if k == "While" and len(ch) == 2:
        return [ch[0]], ch[1]
    if k == "DoWhile" and len(ch) == 2:
        return [ch[1]], ch[0]
    if k == "ForRange" and len(ch) == 3:
        return [], ch[2]
    return [], None


@register
class LoopCondCall(Condition):
    name, min_args, max_args, generator = "loop_cond_call", 1, 16, True
    site_kinds = ("loopcond",)

    def setup(self):
        self.names = names_arg(self.args)

    def generate(self, ctx):
        for f in ctx.files:
            for lp in f.loops:
                conds, body = loop_parts(lp.node)
                if lp.node.get("kind") == "For":
                    conds = conds[:1]
                if not conds or body is None:
                    continue
                written = modified_in(body)
                for x in kids(lp.node)[2:3] if lp.node.get("kind") == "For" else []:
                    written |= modified_in(x) - {""}
                for cond in conds:
                    for n in walk(cond):
                        if n.get("kind") == "Call" and callee(n) in self.names:
                            used = set().union(*(idents_in(a) for a in call_args(n))) if call_args(n) else set()
                            if used & written:
                                continue
                            yield Site("loopcond", f, n.get("line", 0), n.get("col", 0), func=lp.func,
                                       node=n, callee=callee(n), loop_depth=lp.loop_depth + 1,
                                       detail=f"{f.text(n)} is re-evaluated on every iteration although "
                                              f"its argument does not change inside the loop")

    def test(self, ctx, site):
        return site.kind == "loopcond" and site.callee in self.names


@register
class LoopInvariant(Condition):
    name, min_args, max_args, generator = "loop_invariant", 0, 0, True
    site_kinds = ("invariant",)

    @staticmethod
    def interesting(e: dict) -> bool:
        for n in walk(e):
            k = n.get("kind")
            if k == "Call" and callee(n) in PURE_FUNCS:
                return True
            if k == "Binary" and n.get("name") in ("*", "/", "%", "+", "-", "<<", ">>"):
                ch = kids(n)
                if any(c.get("kind") not in ("Literal",) for c in ch) and \
                        sum(1 for c in ch if unwrap(c).get("kind") != "Literal") >= 1 and \
                        not all(unwrap(c).get("kind") == "Literal" for c in ch):
                    # require at least two non-literal operands or a pure call
                    non_lit = [c for c in ch if unwrap(c).get("kind") != "Literal"]
                    if len(non_lit) == 2:
                        return True
        return False

    @staticmethod
    def pure(e: dict) -> bool:
        for n in walk(e):
            k = n.get("kind")
            if k == "Call" and callee(n) not in PURE_FUNCS:
                return False
            if k in ("Assign", "New", "Delete", "Lambda", "Throw") or \
                    (k == "Unary" and n.get("name") in ("++", "--")):
                return False
            if k == "Index" or (k == "Unary" and n.get("name") == "*") or k == "Member":
                return False
        return True

    def generate(self, ctx):
        for f in ctx.files:
            for lp in f.loops:
                conds, body = loop_parts(lp.node)
                if body is None:
                    continue
                written = modified_in(body)
                for c in conds:
                    written |= modified_in(c)
                for x in kids(lp.node):
                    if x is not body and x.get("kind") in ("DeclStmt", "ExprStmt", "VarDecl"):
                        written |= modified_in(x)
                stmts = kids(body) if body.get("kind") == "Block" else [body]
                for st in stmts:
                    cands = []
                    if st.get("kind") == "DeclStmt":
                        cands = [(d, kids(d)[0]) for d in kids(st) if d.get("kind") == "VarDecl" and kids(d)]
                    elif st.get("kind") == "ExprStmt" and kids(st) and kids(st)[0].get("kind") == "Assign" \
                            and kids(st)[0].get("name") == "=":
                        a = kids(st)[0]
                        cands = [(a, kids(a)[1])] if len(kids(a)) == 2 else []
                    for owner, e in cands:
                        if e.get("kind") == "InitList":
                            continue
                        used = idents_in(e)
                        if not used or used & written or not self.pure(e) or not self.interesting(e):
                            continue
                        if owner.get("kind") == "Assign" and idents_in(kids(owner)[0]) & used:
                            continue
                        yield Site("invariant", f, e.get("line", 0), e.get("col", 0), func=lp.func,
                                   node=e, loop_depth=lp.loop_depth + 1,
                                   detail=f"'{f.text(e)}' gives the same value on every iteration; "
                                          f"compute it once before the loop (line {lp.line})")

    def test(self, ctx, site):
        return site.kind == "invariant"


@register
class UnusedVar(Condition):
    name, min_args, max_args, generator = "unused_var", 0, 0, True
    site_kinds = ("unused_var",)

    @staticmethod
    def ignorable(name: str) -> bool:
        low = name.lower()
        return not name or name.startswith("_") or any(w in low for w in ("unused", "dummy", "ignore"))

    def generate(self, ctx):
        for f in ctx.files:
            for s in f.symbols:
                if s.get("kind") != "variable" or self.ignorable(s.get("name", "")):
                    continue
                ty = (s.get("type", "") or "").strip()
                if not (s.get("pointer") or s.get("array") or VALUE_TYPES_FOR_UNUSED.match(ty)):
                    continue
                scope = s.get("scope")
                if scope == "local":
                    if int(s.get("uses", 0)) == 0:
                        yield Site("unused_var", f, s.get("line", 0), 1, name=s["name"],
                                   func=Literal._func_at(f, s.get("line", 0)),
                                   detail=f"local variable '{s['name']}' is "
                                          f"{'assigned but ' if s.get('assigns') or s.get('initialized') else ''}never read")
                elif scope == "global" and not s.get("extern") and not s.get("const"):
                    total = ctx.graph.name_refs.get(s["name"], 0) if ctx.project else int(s.get("uses", 0))
                    if s.get("static") or ctx.project:
                        if total == 0:
                            yield Site("unused_var", f, s.get("line", 0), 1, name=s["name"],
                                       detail=f"global variable '{s['name']}' is never read")

    def test(self, ctx, site):
        return site.kind == "unused_var"


@register
class UnusedFunc(Condition):
    name, min_args, max_args, generator = "unused_func", 0, 0, True
    site_kinds = ("unused_func",)
    ENTRY = {"main", "wmain", "WinMain", "wWinMain", "_tmain", "DllMain"}

    def generate(self, ctx):
        g = ctx.graph
        for f in ctx.files:
            for fn in f.funcs:
                n = fn.node
                if fn.base in self.ENTRY or fn.is_method or has(n, "operator") or has(n, "virtual") \
                        or has(n, "template_params") or fn.base.startswith(("test", "TEST", "~")):
                    continue
                if not fn.is_static and not g.has_main:
                    continue   # library code: functions are part of the public API
                refs = g.name_refs.get(fn.base, 0)
                if refs == 0:
                    yield Site("unused_func", f, fn.line, n.get("col", 0), func=fn, node=n, name=fn.name,
                               detail=f"function '{fn.name}' is defined but never called")

    def test(self, ctx, site):
        return site.kind == "unused_func"


@register
class ByValueParam(Condition):
    name, min_args, max_args, generator = "byvalue_param", 1, 1, True
    site_kinds = ("byvalue",)

    def setup(self):
        self.regex = self.compile_regex(self.args[0])

    def generate(self, ctx):
        for f in ctx.files:
            for fn in f.funcs:
                # "sink" parameters taken by value and then std::move'd are idiomatic
                moved = {base_name(a.get("name", "")) for n in walk(fn.node)
                         if n.get("kind") == "Call" and callee(n) == "move"
                         for a in call_args(n)[:1] if unwrap(a).get("kind") == "Ident"}
                for p in fn.params:
                    if has(p, "pointer") or has(p, "reference") or p.get("name") in moved:
                        continue
                    ty = p.get("type", "")
                    if self.regex.search(ty):
                        yield Site("byvalue", f, p.get("line", 0), p.get("col", 0), func=fn, node=p,
                                   name=p.get("name", ""),
                                   detail=f"parameter '{p.get('name')}' of type '{ty}' is copied on every "
                                          f"call; pass it as 'const {ty}&'")

    def test(self, ctx, site):
        return site.kind == "byvalue"


@register
class SyntaxError_(Condition):
    name, min_args, max_args, generator = "syntax_error", 0, 0, True
    site_kinds = ("syntax",)

    def generate(self, ctx):
        for f in ctx.files:
            for e in f.errors:
                conf = "Potential" if (e.get("phase") == "parser" and f.advanced) else "Confirmed"
                yield Site("syntax", f, e.get("line", 0), e.get("col", 0), confidence=conf,
                           detail=f"{e.get('phase')} error: {e.get('message')}",
                           func=Literal._func_at(f, e.get("line", 0)))

    def test(self, ctx, site):
        return site.kind == "syntax"


def _header_is_known(path: str, graph: ProjectGraph, f: FileIR) -> bool:
    return path in STD_HEADERS or path.endswith((".h", ".hpp")) and path in STD_HEADERS


@register
class Undeclared(Condition):
    name, min_args, max_args, generator = "undeclared", 0, 0, True
    site_kinds = ("undeclared",)

    def generate(self, ctx):
        g = ctx.graph
        for f in ctx.files:
            unknown_headers = sorted(x for x in g.external_includes.get(f.rel, set()) if x not in STD_HEADERS)
            unknown_headers += sorted(g.missing_includes.get(f.rel, set()))
            for inc in ctx.graph.includes_closure(f.rel):
                unknown_headers += [x for x in g.external_includes.get(inc, set()) if x not in STD_HEADERS]
            seen: set[tuple[str, str]] = set()
            for u in f.unresolved:
                name = u.get("name", "")
                if u.get("call") or u.get("in_method") or "::" in name:
                    continue
                if name in BUILTIN_NAMES or re.fullmatch(r"[A-Z0-9_]+", name) or name.startswith("__"):
                    continue
                if name in g.known_names or name in g.defs:
                    continue
                key = (name, u.get("function", ""))
                if key in seen:
                    continue
                seen.add(key)
                conf = "Potential" if unknown_headers or f.advanced else "Confirmed"
                yield Site("undeclared", f, u.get("line", 0), u.get("col", 0), name=name,
                           func=Literal._func_at(f, u.get("line", 0)), confidence=conf,
                           detail=f"'{name}' is not declared in this file, its headers or any other "
                                  f"project file" + (f" (it may come from {unknown_headers[0]})" if unknown_headers else ""))

    def test(self, ctx, site):
        return site.kind == "undeclared"


@register
class Uninitialized(Condition):
    name, min_args, max_args, generator = "uninitialized", 0, 0, True
    site_kinds = ("uninit",)

    def generate(self, ctx):
        g = ctx.graph
        for f in ctx.files:
            for u in f.uninitialized:
                conf = "Confirmed"
                callee_name = base_name(u.get("arg_of", ""))
                if callee_name:
                    defs = g.defs.get(callee_name, [])
                    idx = int(u.get("arg_index", -1))
                    if any(idx < len(d.params) and has(d.params[idx], "reference") for d in defs):
                        continue  # passed by reference: the callee initialises it
                    if not defs and callee_name not in NON_OWNING and callee_name not in FORMAT_INDEX:
                        conf = "Potential"
                yield Site("uninit", f, u.get("line", 0), u.get("col", 0), name=u.get("name", ""),
                           func=Literal._func_at(f, u.get("line", 0)), confidence=conf,
                           detail=f"'{u.get('name')}' (declared on line {u.get('decl_line')}) is read "
                                  f"before it is assigned a value")

    def test(self, ctx, site):
        return site.kind == "uninit"


@register
class MissingReturn(Condition):
    name, min_args, max_args, generator = "missing_return", 0, 0, True
    site_kinds = ("noreturn",)

    def generate(self, ctx):
        for f in ctx.files:
            for fn in f.funcs:
                n = fn.node
                ty = re.sub(r"\b(const|volatile|constexpr|static|inline|virtual)\b", "", fn.return_type).strip()
                if not ty or ty in ("void", "auto", "decltype(auto)") or fn.base in UnusedFunc.ENTRY:
                    continue
                if has(n, "constructor") or has(n, "destructor") or attr(n, "always_returns") != "0":
                    continue
                if any(x.get("kind") == "Error" for x in walk(fn.body)):
                    continue  # body did not parse completely
                yield Site("noreturn", f, fn.line, n.get("col", 0), func=fn, node=n, name=fn.name,
                           detail=f"control can reach the end of non-void function '{fn.name}' "
                                  f"(returns {fn.return_type}) without a return statement")

    def test(self, ctx, site):
        return site.kind == "noreturn"


@register
class AssignInCond(Condition):
    name, min_args, max_args, generator = "assign_in_cond", 0, 0, True
    site_kinds = ("assigncond",)

    def generate(self, ctx):
        for f in ctx.files:
            for c in f.conditions:
                n = c.node
                owner = c.stmt
                if owner is None or owner.get("kind") not in ("If", "While", "DoWhile", "For"):
                    continue
                if n.get("kind") == "Assign" and n.get("name") == "=" and not has(n, "paren"):
                    yield Site("assigncond", f, n.get("line", 0), n.get("col", 0), func=c.func, node=n,
                               detail=f"'{f.text(n)}' assigns instead of comparing; use '==' or wrap the "
                                      f"assignment in extra parentheses if intended")

    def test(self, ctx, site):
        return site.kind == "assigncond"


@register
class MissingBraces(Condition):
    name, min_args, max_args, generator = "missing_braces", 0, 0, True
    site_kinds = ("braces",)

    def generate(self, ctx):
        for f in ctx.files:
            for c in f.controls:
                n = c.node
                k, ch = n.get("kind"), kids(n)
                bodies = []
                if k == "If":
                    if len(ch) >= 2:
                        bodies.append(("if", ch[1]))
                    if len(ch) >= 3 and ch[2].get("kind") != "If":
                        bodies.append(("else", ch[2]))
                elif k == "While" and len(ch) == 2:
                    bodies.append(("while", ch[1]))
                elif k == "For" and len(ch) == 4:
                    bodies.append(("for", ch[3]))
                elif k == "ForRange" and len(ch) == 3:
                    bodies.append(("for", ch[2]))
                elif k == "DoWhile" and len(ch) == 2:
                    bodies.append(("do", ch[0]))
                for what, body in bodies:
                    if body.get("kind") not in ("Block",):
                        yield Site("braces", f, n.get("line", 0), n.get("col", 0), func=c.func, node=n,
                                   detail=f"the body of this '{what}' (line {body.get('line')}) is not "
                                          f"enclosed in braces")

    def test(self, ctx, site):
        return site.kind == "braces"


@register
class Unreachable(Condition):
    name, min_args, max_args, generator = "unreachable", 0, 0, True
    site_kinds = ("unreachable",)
    JUMPS = {"Return", "Break", "Continue", "Goto"}

    @classmethod
    def terminates(cls, st: dict) -> bool:
        if st.get("kind") in cls.JUMPS:
            return True
        if st.get("kind") == "ExprStmt" and kids(st):
            e = kids(st)[0]
            return e.get("kind") == "Throw" or (e.get("kind") == "Call" and callee(e) in NORETURN_CALLS)
        return False

    def generate(self, ctx):
        for f in ctx.files:
            for b in f.blocks:
                ch = kids(b.node)
                for i, st in enumerate(ch[:-1]):
                    if not self.terminates(st):
                        continue
                    nxt = ch[i + 1]
                    if nxt.get("kind") in ("Label", "Case", "Default", "Empty", "Error", "Directive",
                                           "Include", "Macro", "Block"):
                        break
                    yield Site("unreachable", f, nxt.get("line", 0), nxt.get("col", 0), func=b.func,
                               node=nxt, detail=f"this statement can never execute: it follows a "
                                                f"{st.get('kind').lower()} on line {st.get('line')}")
                    break

    def test(self, ctx, site):
        return site.kind == "unreachable"


# --------------------------------------------------------------------------
# compilation of rule match expressions
# --------------------------------------------------------------------------

@dataclass
class CompiledCond:
    cond: Condition
    negated: bool


def validate_conditions(rule) -> list[CompiledCond]:
    compiled: list[CompiledCond] = []
    for spec in rule.conds:
        cls = REGISTRY.get(spec.name)
        if cls is None:
            raise ValueError(f"unknown condition '{spec.name}' (known: {', '.join(sorted(REGISTRY))})")
        compiled.append(CompiledCond(cls(spec.args), spec.negated))
    if not any(c.cond.generator and not c.negated for c in compiled):
        raise ValueError("match needs at least one non-negated site-producing condition "
                         "(e.g. call(...), literal(...), leak(...))")
    if rule.scope == "file" and any(isinstance(c.cond, XfileCall) for c in compiled):
        raise ValueError("xfile_call() requires 'scope: project'")
    return compiled
