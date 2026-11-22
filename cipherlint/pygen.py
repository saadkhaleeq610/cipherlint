"""Cross-language back end: C/C++ (core subset) -> Python 3.

The whole project is translated into one self-contained Python module.
Translation is type-directed: every expression is given a C type category
so that C semantics survive the change of language:

* integer ``/`` and ``%`` truncate toward zero (``crt.idiv`` / ``crt.imod``),
* ``char`` values are integers (``'a'`` -> 97, ``%c`` prints them),
* ``char`` arrays are ``bytearray`` buffers with a NUL terminator,
* arrays and pointers-to-arrays are Python lists (passed by reference),
* structs are ``@dataclass`` objects copied on by-value assignment/passing,
* ``for`` loops become ``range()`` when provably equivalent, otherwise a
  ``while`` loop whose ``continue`` statements still execute the step,
* ``do``/``while``, ``switch``, static locals and globals are handled.

Constructs with no faithful Python equivalent (pointer arithmetic, goto,
address-of a scalar, references to scalars, classes with methods, ...) are
never guessed: the enclosing function becomes a stub that raises
``NotImplementedError`` and the reason is listed in the translation report.
"""

from __future__ import annotations

import keyword
import re
from dataclasses import dataclass, field

from .conditions import PURE_FUNCS, modified_in
from .ir import FileIR, FuncInfo, attr, base_name, call_args, callee, decode_c_string, has, kids, parse_int, unwrap

# --------------------------------------------------------------------------
# C types
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class CType:
    cat: str                    # int char float str buf array struct ptr void unknown
    elem: "CType | None" = None
    struct: str = ""
    dims: tuple = ()            # C source text of each array dimension
    const: bool = False

    @property
    def numeric(self) -> bool:
        return self.cat in ("int", "char", "float")


INT, CHAR, FLOAT = CType("int"), CType("char"), CType("float")
STR, BUF, VOID, UNKNOWN, PTR = CType("str"), CType("buf"), CType("void"), CType("unknown"), CType("ptr")

INT_WORDS = {"int", "short", "long", "unsigned", "signed", "size_t", "ssize_t", "bool", "_Bool",
             "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
             "ptrdiff_t", "intptr_t", "uintptr_t", "wchar_t", "time_t", "__int64", "DWORD", "BOOL", "UINT"}
FLOAT_WORDS = {"float", "double"}
SIZES = {"char": 1, "bool": 1, "short": 2, "int": 4, "unsigned": 4, "float": 4, "long": 8, "double": 8,
         "size_t": 8}

KNOWN_CONSTANTS = {
    "NULL": ("None", PTR), "nullptr": ("None", PTR), "EOF": ("-1", INT), "INT_MAX": ("2147483647", INT),
    "INT_MIN": ("(-2147483648)", INT), "UINT_MAX": ("4294967295", INT),
    "LONG_MAX": ("9223372036854775807", INT), "LLONG_MAX": ("9223372036854775807", INT),
    "SIZE_MAX": ("18446744073709551615", INT), "CHAR_MAX": ("127", INT), "CHAR_MIN": ("(-128)", INT),
    "SHRT_MAX": ("32767", INT), "RAND_MAX": ("32767", INT), "EXIT_SUCCESS": ("0", INT),
    "EXIT_FAILURE": ("1", INT), "M_PI": ("math.pi", FLOAT), "M_E": ("math.e", FLOAT),
    "stdout": ("sys.stdout", UNKNOWN), "stderr": ("sys.stderr", UNKNOWN), "stdin": ("sys.stdin", UNKNOWN),
    "npos": ("-1", INT), "true": ("True", INT), "false": ("False", INT),
}

MATH_FUNCS = {"sqrt", "pow", "fabs", "floor", "ceil", "sin", "cos", "tan", "asin", "acos", "atan",
              "atan2", "exp", "log", "log10", "log2", "fmod", "hypot", "trunc", "cbrt", "round"}
CTYPE_FUNCS = {"isdigit", "isalpha", "isalnum", "isspace", "isupper", "islower", "isxdigit", "ispunct",
               "toupper", "tolower"}

RESERVED = set(keyword.kwlist) | {"len", "int", "float", "str", "print", "range", "list", "dict", "set",
                                   "bool", "chr", "ord", "abs", "min", "max", "sum", "input", "sys", "math",
                                   "copy", "crt", "object", "type", "id", "iter", "next", "map", "filter",
                                   "open", "format", "round", "divmod", "all", "any", "hex", "oct", "bin",
                                   "super", "tuple", "bytes", "bytearray", "dataclass", "field", "match",
                                   "case", "self", "main_args", "exec", "eval", "vars", "locals", "globals"}


class Unsupported(Exception):
    pass


def py_name(name: str) -> str:
    name = base_name(name)
    if name in RESERVED or name.startswith("__"):
        return name + "_"
    return name


# --------------------------------------------------------------------------
# runtime emitted into every generated module
# --------------------------------------------------------------------------

RUNTIME = r'''
class crt:
    """Minimal C runtime emulation used by the translated code."""
    _pending = []
    _seed = 1

    @staticmethod
    def idiv(a, b):
        if isinstance(a, float) or isinstance(b, float):
            return a / b
        q = abs(a) // abs(b)
        return q if (a >= 0) == (b >= 0) else -q

    @staticmethod
    def imod(a, b):
        return a - b * crt.idiv(a, b)

    @staticmethod
    def int_(x):
        return int(x)

    @staticmethod
    def char(x):
        x = int(x) & 0xFF
        return x - 256 if x > 127 else x

    @staticmethod
    def ch(s, i):
        """s[i] as a C char (an int); 0 at the terminating NUL position."""
        if isinstance(s, str):
            return ord(s[i]) if 0 <= i < len(s) else 0
        return s[i] if 0 <= i < len(s) else 0

    @staticmethod
    def cstr(x):
        if x is None:
            return "(null)"
        if isinstance(x, (bytearray, bytes)):
            return bytes(x).split(b"\0", 1)[0].decode("latin-1")
        if isinstance(x, list):
            return "".join(chr(c) for c in x).split("\0", 1)[0]
        return str(x)

    @staticmethod
    def buf(s, n=None):
        data = s.encode("latin-1")
        b = bytearray(len(data) + 1 if n is None else n)
        b[:min(len(data), len(b))] = data[:len(b)]
        return b

    @staticmethod
    def ndarray(dims, init, default):
        n = dims[0] if dims[0] is not None else len(init or [])
        out = []
        for i in range(n):
            sub = init[i] if init is not None and i < len(init) else None
            if len(dims) > 1:
                out.append(crt.ndarray(dims[1:], sub, default))
            elif sub is not None:
                out.append(sub)
            else:
                out.append(default() if callable(default) else default)
        return out

    @staticmethod
    def copy(x):
        import copy as _copy
        return _copy.deepcopy(x)

    # ---- strings -------------------------------------------------------
    @staticmethod
    def strlen(s):
        return len(crt.cstr(s))

    @staticmethod
    def strcmp(a, b):
        a, b = crt.cstr(a), crt.cstr(b)
        return (a > b) - (a < b)

    @staticmethod
    def strncmp(a, b, n):
        return crt.strcmp(crt.cstr(a)[:n], crt.cstr(b)[:n])

    @staticmethod
    def strcpy(dst, src):
        data = crt.cstr(src).encode("latin-1")
        if len(data) >= len(dst):
            raise RuntimeError("buffer overflow: %d bytes copied into a %d-byte buffer" % (len(data) + 1, len(dst)))
        dst[:len(data)] = data
        dst[len(data)] = 0
        return dst

    @staticmethod
    def strncpy(dst, src, n):
        data = crt.cstr(src).encode("latin-1")[:n]
        for i in range(n):
            dst[i] = data[i] if i < len(data) else 0
        return dst

    @staticmethod
    def strcat(dst, src):
        return crt.strcpy(dst, crt.cstr(dst) + crt.cstr(src))

    @staticmethod
    def strncat(dst, src, n):
        return crt.strcpy(dst, crt.cstr(dst) + crt.cstr(src)[:n])

    @staticmethod
    def find(s, sub):
        return crt.cstr(s).find(chr(sub) if isinstance(sub, int) else crt.cstr(sub))

    @staticmethod
    def memset(a, v, n):
        for i in range(min(n, len(a))):
            a[i] = v & 0xFF if isinstance(a, bytearray) else v
        return a

    @staticmethod
    def memcpy(dst, src, n):
        dst[:n] = src[:n]
        return dst

    @staticmethod
    def atoi(s):
        import re as _re
        m = _re.match(r"\s*([-+]?\d+)", crt.cstr(s))
        return int(m.group(1)) if m else 0

    @staticmethod
    def atof(s):
        import re as _re
        m = _re.match(r"\s*([-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?)", crt.cstr(s))
        return float(m.group(1)) if m else 0.0

    # ---- <ctype.h> on int character codes ----------------------------------
    isdigit = staticmethod(lambda c: int(48 <= c <= 57))
    isalpha = staticmethod(lambda c: int(65 <= c <= 90 or 97 <= c <= 122))
    isalnum = staticmethod(lambda c: int(crt.isalpha(c) or crt.isdigit(c)))
    isspace = staticmethod(lambda c: int(c in (9, 10, 11, 12, 13, 32)))
    isupper = staticmethod(lambda c: int(65 <= c <= 90))
    islower = staticmethod(lambda c: int(97 <= c <= 122))
    isxdigit = staticmethod(lambda c: int(crt.isdigit(c) or 65 <= c <= 70 or 97 <= c <= 102))
    ispunct = staticmethod(lambda c: int(33 <= c <= 126 and not crt.isalnum(c)))
    toupper = staticmethod(lambda c: c - 32 if 97 <= c <= 122 else c)
    tolower = staticmethod(lambda c: c + 32 if 65 <= c <= 90 else c)

    # ---- formatted output ------------------------------------------------
    _FMT = None

    @staticmethod
    def format(fmt, args):
        import re as _re
        if crt._FMT is None:
            crt._FMT = _re.compile(r"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|L|z|j|t|I64)?"
                                   r"([diouxXeEfFgGcspn%])")
        fmt = crt.cstr(fmt)
        out, pos, ai = [], 0, 0
        for m in crt._FMT.finditer(fmt):
            out.append(fmt[pos:m.start()])
            pos = m.end()
            flags, width, prec, length, conv = m.groups()
            if conv == "%":
                out.append("%")
                continue
            if width == "*":
                width, ai = str(args[ai]), ai + 1
            if prec == "*":
                prec, ai = str(args[ai]), ai + 1
            arg = args[ai] if ai < len(args) else 0
            ai += 1
            spec = "%" + flags + (width or "") + ("." + prec if prec is not None else "")
            if conv in "di":
                out.append((spec + "d") % int(arg))
            elif conv == "u":
                v = int(arg)
                if v < 0:
                    v += 2 ** 64 if length in ("l", "ll", "z", "j", "I64") else 2 ** 32
                out.append((spec + "d") % v)
            elif conv in "oxX":
                v = int(arg)
                if v < 0:
                    v += 2 ** 64 if length in ("l", "ll", "z", "j", "I64") else 2 ** 32
                out.append((spec + conv) % v)
            elif conv in "eEfFgG":
                out.append((spec + conv) % float(arg))
            elif conv == "c":
                out.append((spec + "s") % (chr(arg & 0xFF) if isinstance(arg, int) else str(arg)[:1]))
            elif conv == "s":
                out.append((spec + "s") % crt.cstr(arg))
            elif conv == "p":
                out.append("0x%x" % id(arg))
        out.append(fmt[pos:])
        return "".join(out)

    @staticmethod
    def printf(fmt, *args):
        s = crt.format(fmt, args)
        sys.stdout.write(s)
        return len(s)

    @staticmethod
    def fprintf(stream, fmt, *args):
        s = crt.format(fmt, args)
        stream.write(s)
        return len(s)

    @staticmethod
    def sprintf(dst, fmt, *args):
        s = crt.format(fmt, args)
        crt.strcpy(dst, s)
        return len(s)

    @staticmethod
    def snprintf(dst, n, fmt, *args):
        s = crt.format(fmt, args)
        if n > 0:
            crt.strcpy(dst, s[:n - 1])
        return len(s)

    @staticmethod
    def puts(s):
        sys.stdout.write(crt.cstr(s) + "\n")
        return 0

    @staticmethod
    def putchar(c):
        sys.stdout.write(chr(c & 0xFF))
        return c

    @staticmethod
    def cout(stream, *items):
        parts = []
        for x in items:
            if isinstance(x, bool):
                parts.append("1" if x else "0")
            elif isinstance(x, float):
                parts.append("%g" % x)
            elif isinstance(x, (bytearray, bytes, list)):
                parts.append(crt.cstr(x))
            else:
                parts.append(str(x))
        stream.write("".join(parts))

    # ---- input -----------------------------------------------------------
    @staticmethod
    def _getc():
        if crt._pending:
            return crt._pending.pop()
        sys.stdout.flush()
        return sys.stdin.read(1)

    @staticmethod
    def _ungetc(c):
        if c:
            crt._pending.append(c)

    @staticmethod
    def getchar():
        c = crt._getc()
        return ord(c) if c else -1

    @staticmethod
    def _token():
        c = crt._getc()
        while c and c.isspace():
            c = crt._getc()
        if not c:
            return None
        tok = []
        while c and not c.isspace():
            tok.append(c)
            c = crt._getc()
        crt._ungetc(c)
        return "".join(tok)

    @staticmethod
    def read_int():
        t = crt._token()
        try:
            return int(t) if t is not None else 0
        except ValueError:
            return crt.atoi(t)

    @staticmethod
    def read_float():
        t = crt._token()
        return crt.atof(t) if t is not None else 0.0

    @staticmethod
    def read_word():
        t = crt._token()
        return t if t is not None else ""

    @staticmethod
    def read_char():
        c = crt._getc()
        while c and c.isspace():
            c = crt._getc()
        return ord(c) if c else -1

    @staticmethod
    def getline():
        line = []
        c = crt._getc()
        while c and c != "\n":
            line.append(c)
            c = crt._getc()
        return "".join(line)

    @staticmethod
    def fgets(dst, n, stream=None, strip_newline=False):
        """fgets(); with strip_newline it behaves like gets() (no size limit in C!)."""
        if stream is not None and stream is not sys.stdin:
            line = stream.readline(max(n - 1, 0))
            if not line:
                return None
        else:
            chars = []
            c = crt._getc()
            if not c:
                return None
            while c:
                if c == "\n":
                    if not strip_newline:
                        chars.append(c)
                    break
                chars.append(c)
                if not strip_newline and len(chars) >= n - 1:
                    break
                c = crt._getc()
            line = "".join(chars)
        crt.strcpy(dst, line)
        return dst

    @staticmethod
    def strcspn(s, reject):
        s, reject = crt.cstr(s), crt.cstr(reject)
        for i, c in enumerate(s):
            if c in reject:
                return i
        return len(s)

    @staticmethod
    def system(cmd):
        import os
        sys.stdout.flush()
        return os.system(crt.cstr(cmd))

    @staticmethod
    def fopen(path, mode):
        try:
            return open(crt.cstr(path), crt.cstr(mode).replace("b", "") or "r", encoding="latin-1", newline="")
        except OSError:
            return None

    @staticmethod
    def fclose(f):
        if f is not None:
            f.close()
        return 0

    @staticmethod
    def fputc(c, f):
        f.write(chr(c & 0xFF))
        return c

    @staticmethod
    def fgetc(f):
        c = f.read(1) if f is not sys.stdin else crt._getc()
        return ord(c) if c else -1

    @staticmethod
    def scanf(fmt):
        import re as _re
        vals = []
        for m in _re.finditer(r"%(\*)?(\d+)?(hh|h|ll|l|L|z)?([difeEgGsc]|\[[^\]]*\])", crt.cstr(fmt)):
            skip, width, length, conv = m.groups()
            if conv in ("d", "i"):
                v = crt.read_int()
            elif conv in "feEgG":
                v = crt.read_float()
            elif conv == "c":
                c = crt._getc()
                v = ord(c) if c else -1
            elif conv.startswith("["):
                v = crt.getline()
            else:
                v = crt.read_word()
                if width:
                    v = v[:int(width)]
            if not skip:
                vals.append(v)
        return vals

    # ---- <stdlib.h> -------------------------------------------------------
    @staticmethod
    def rand():
        crt._seed = (crt._seed * 214013 + 2531011) & 0xFFFFFFFF
        return (crt._seed >> 16) & 0x7FFF

    @staticmethod
    def srand(seed):
        crt._seed = seed & 0xFFFFFFFF

    @staticmethod
    def time(_=None):
        import time as _time
        return int(_time.time())

    @staticmethod
    def exit(code=0):
        sys.stdout.flush()
        raise SystemExit(code)

    @staticmethod
    def free(_p=None):
        pass

    @staticmethod
    def run_main(main):
        import inspect
        n = len(inspect.signature(main).parameters)
        try:
            rc = main(len(sys.argv), list(sys.argv)) if n >= 2 else main()
        finally:
            sys.stdout.flush()
        return int(rc or 0)
'''


# --------------------------------------------------------------------------
# translation
# --------------------------------------------------------------------------

@dataclass
class FuncReport:
    name: str
    file: str
    line: int
    status: str          # translated | stub | skipped
    reason: str = ""


@dataclass
class PyResult:
    code: str
    functions: list[FuncReport]
    notes: list[str] = field(default_factory=list)

    @property
    def translated(self) -> int:
        return sum(1 for f in self.functions if f.status == "translated")

    @property
    def stubs(self) -> list[FuncReport]:
        return [f for f in self.functions if f.status != "translated"]


@dataclass
class FuncCtx:
    fn: FuncInfo | None
    vars: dict[str, CType] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)  # C name -> Python name
    assigned: set[str] = field(default_factory=set)
    loops: list = field(default_factory=list)            # step lines for "continue" (None = plain)
    ret: CType = VOID


class PyGen:
    def __init__(self, files: list[FileIR], macros: dict):
        self.files = files
        self.macros = macros
        self.records: dict[str, dict[str, CType]] = {}     # struct -> field -> type
        self.record_order: list[str] = []
        self.typedefs: dict[str, str] = {}                 # alias -> struct name
        self.enums: dict[str, str] = {}                    # enumerator -> python value
        self.globals: dict[str, CType] = {}
        self.global_names: dict[str, str] = {}
        self.funcs: dict[str, FuncInfo] = {}
        self.consts: list[str] = []
        self.module_lines: list[str] = []
        self.uid = 0
        self.statics: list[str] = []

    # ------------------------------------------------------------ types
    def struct_of(self, words: list[str]) -> str | None:
        for w in words:
            w = base_name(w)
            if w in self.records:
                return w
            if w in self.typedefs:
                return self.typedefs[w]
        return None

    def ctype(self, type_text: str, pointer: int = 0, dims: list[str] | None = None,
              reference: bool = False) -> CType:
        text = (type_text or "").strip()
        const = bool(re.search(r"\bconst\b|\bconstexpr\b", text))
        m = re.search(r"(?:std::)?vector\s*<(.+)>", text)
        if m:
            base = CType("array", elem=self.ctype(m.group(1)))
        elif re.search(r"(?:std::)?(?:basic_)?string\b", text) and "string_view" not in text:
            base = STR
        else:
            words = [w for w in re.findall(r"[A-Za-z_][\w:]*", text)
                     if w not in ("const", "volatile", "static", "struct", "enum", "class", "union",
                                  "constexpr", "register", "inline", "extern", "mutable")]
            st = self.struct_of(words)
            if words and words[-1] == "FILE":
                base = CType("file")
            elif "enum" in text.split():
                base = INT
            elif st:
                base = CType("struct", struct=st)
            elif any(w in FLOAT_WORDS for w in words):
                base = FLOAT
            elif "char" in words and not any(w in ("int", "short", "long") for w in words):
                base = CHAR
            elif any(base_name(w) in INT_WORDS for w in words) or (words and words[-1] in self.enum_types):
                base = INT
            elif words == ["void"]:
                base = VOID
            elif words == ["auto"]:
                base = UNKNOWN
            else:
                base = UNKNOWN
        t = base
        for _ in range(pointer):
            if t.cat == "char":
                t = STR if const else BUF
            elif t.cat == "struct":
                t = CType("struct", struct=t.struct)   # pointer to struct: reference semantics
            elif t.cat in ("void", "file"):
                t = PTR if t.cat == "void" else t
            else:
                t = CType("array", elem=t)
        if dims:
            for d in reversed(dims):
                if t.cat == "char" and d is dims[-1]:
                    t = CType("buf", dims=(d,))
                else:
                    t = CType("array", elem=t, dims=(d,))
        if const and t.cat in ("str", "buf") and pointer:
            t = STR
        return CType(t.cat, t.elem, t.struct, t.dims, const)

    @property
    def enum_types(self) -> set:
        return getattr(self, "_enum_types", set())

    def default_value(self, t: CType) -> str:
        return {"int": "0", "char": "0", "float": "0.0", "str": '""', "buf": "bytearray(1)",
                "array": "[]", "ptr": "None", "unknown": "None"}.get(t.cat, f"{py_name(t.struct)}()"
                                                                  if t.cat == "struct" else "None")

    def sizeof_type(self, t: CType) -> int | None:
        if t.cat in ("int",):
            return 4
        if t.cat == "char":
            return 1
        if t.cat == "float":
            return 8
        if t.cat in ("str", "ptr"):
            return 8
        if t.cat == "struct":
            fields = self.records.get(t.struct, {})
            sizes = [self.sizeof_type(f) for f in fields.values()]
            return None if any(s is None for s in sizes) else sum(sizes)  # type: ignore[arg-type]
        if t.cat in ("array", "buf") and t.dims:
            n = self.const_int(t.dims[0])
            inner = self.sizeof_type(t.elem) if t.elem else 1
            return None if n is None or inner is None else n * inner
        return 8 if t.cat in ("array", "buf") else None

    def const_int(self, text: str) -> int | None:
        from .ir import resolve_int
        return resolve_int(text, self.macros)

    # ------------------------------------------------------------ driver
    def translate(self, title: str) -> PyResult:
        reports: list[FuncReport] = []
        self._enum_types = set()
        # pass 1: types, constants, globals, functions
        for f in self.files:
            self.collect(f.ast, f)
        for f in self.files:
            for name, m in f.macros.items():
                self.macro_const(name, m)
        lines = ["#!/usr/bin/env python3",
                 f"# Generated by CipherLint (C/C++ -> Python) from {title}.",
                 "# Sources: " + ", ".join(f.rel for f in self.files),
                 "# Run:  python output.py [args]",
                 "import math", "import sys", "from dataclasses import dataclass, field", ""]
        lines += RUNTIME.strip("\n").splitlines()
        lines.append("")
        if self.consts:
            lines += ["", "# ---- constants (#define / enum) ----"] + self.consts
        for st in self.record_order:
            lines += ["", "", "@dataclass", f"class {py_name(st)}:"]
            flds = self.records[st]
            if not flds:
                lines.append("    pass")
            for fname, ft in flds.items():
                lines.append(f"    {py_name(fname)}: object = {self.field_default(ft)}")
        # globals
        gl = []
        for f in self.files:
            for n in kids(f.ast):
                for v in self.top_vars(n):
                    try:
                        gl += self.global_var(v)
                    except Unsupported as exc:
                        gl.append(f"{py_name(v.get('name', ''))} = None  # unsupported global: {exc}")
        if gl:
            lines += ["", "# ---- global variables ----"] + gl
        # functions
        seen: set[str] = set()
        body_lines: list[str] = []
        for f in self.files:
            for fn in f.funcs:
                key = fn.base
                if fn.is_method or has(fn.node, "macro_defined") or "::" in fn.name:
                    reports.append(FuncReport(fn.name, f.rel, fn.line, "skipped",
                                              "C++ class methods / macro-generated functions are not translated"))
                    continue
                if key in seen:
                    reports.append(FuncReport(fn.name, f.rel, fn.line, "skipped", "duplicate definition"))
                    continue
                seen.add(key)
                try:
                    code = self.function(fn)
                    reports.append(FuncReport(fn.name, f.rel, fn.line, "translated"))
                except Unsupported as exc:
                    code = self.stub(fn, str(exc))
                    reports.append(FuncReport(fn.name, f.rel, fn.line, "stub", str(exc)))
                body_lines += ["", ""] + code
        if self.statics:
            lines += ["", "# ---- static local variables ----"] + self.statics
        lines += body_lines
        if "main" in self.funcs:
            lines += ["", "", 'if __name__ == "__main__":', "    sys.exit(crt.run_main(main))"]
        return PyResult("\n".join(lines) + "\n", reports)

    def collect(self, node: dict, f: FileIR) -> None:
        prev = None
        for n in kids(node):
            k = n.get("kind")
            if k == "Namespace":
                self.collect(n, f)
            elif k == "Record" and not has(n, "forward"):
                name = n.get("name") or ""
                if not name:
                    name = f"_anon{len(self.record_order)}"
                if name not in self.records:
                    self.records[name] = {}
                    self.record_order.append(name)
                    for m in kids(n):
                        if m.get("kind") == "VarDecl":
                            dims = [d for d in attr(m, "array_dims").split(";") if d] if has(m, "array") else []
                            self.records[name][m.get("name", "")] = self.ctype(
                                m.get("type", ""), int(attr(m, "pointer", "0") or 0), dims)
                n["_py_name"] = name
            elif k == "Typedef":
                # typedef struct {...} Point;  /  typedef struct Node Node;
                ty = n.get("type", "")
                target = None
                if prev is not None and prev.get("kind") == "Record" and "<anonymous>" in ty:
                    target = prev.get("_py_name")
                elif ty.split():
                    target = self.struct_of([ty.split()[-1]])
                if target:
                    self.typedefs[n.get("name", "")] = target
            elif k == "Enum":
                value = -1
                if n.get("name"):
                    self._enum_types.add(n.get("name"))
                for e in kids(n):
                    if e.get("value"):
                        v = self.const_int(e.get("value"))
                        if v is None:
                            v = self.enum_lookup(e.get("value"))
                        value = v if v is not None else value + 1
                    else:
                        value += 1
                    pname = py_name(e.get("name", ""))
                    if e.get("name") not in self.enums:
                        self.enums[e.get("name")] = pname
                        self.consts.append(f"{pname} = {value}")
            elif k == "Function" and has(n, "definition"):
                self.funcs.setdefault(base_name(n.get("name", "")), next(
                    (fn for fn in f.funcs if fn.node is n), None))  # type: ignore[arg-type]
            elif k == "VarDecl":
                dims = [d for d in attr(n, "array_dims").split(";") if d] if has(n, "array") else []
                self.globals[n.get("name", "")] = self.ctype(n.get("type", ""), int(attr(n, "pointer", "0") or 0), dims)
                self.global_names[n.get("name", "")] = py_name(n.get("name", ""))
            prev = n

    def enum_lookup(self, text: str) -> int | None:
        for line in self.consts:
            name, _, val = line.partition(" = ")
            if name == py_name(text.strip()):
                return int(val)
        return None

    def macro_const(self, name: str, m: dict) -> None:
        if m.get("function_like") or name in self.enums or any(c.startswith(py_name(name) + " ") for c in self.consts):
            return
        v = (m.get("value") or "").strip()
        if re.fullmatch(r"\(?\s*-?\s*(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\s*\)?", v):
            self.consts.append(f"{py_name(name)} = {parse_int(v.strip('() ').replace(' ', ''))}")
        elif re.fullmatch(r"-?\d+\.\d*([eE][-+]?\d+)?[fFlL]?|-?\d+[eE][-+]?\d+[fFlL]?", v):
            self.consts.append(f"{py_name(name)} = {float(v.rstrip('fFlL'))!r}")
        elif re.fullmatch(r'"((?:[^"\\]|\\.)*)"', v):
            self.consts.append(f"{py_name(name)} = {decode_c_string(v[1:-1])!r}")
        elif re.fullmatch(r"'((?:[^'\\]|\\.)+)'", v):
            self.consts.append(f"{py_name(name)} = {ord(decode_c_string(v[1:-1])[0])}")

    def macro_type(self, name: str) -> CType | None:
        m = self.macros.get(name)
        if m is None or m.get("function_like"):
            return None
        v = (m.get("value") or "").strip()
        if v.startswith('"'):
            return STR
        if v.startswith("'"):
            return CHAR
        if re.fullmatch(r"-?\d+\.\d*([eE][-+]?\d+)?[fFlL]?", v):
            return FLOAT
        if re.fullmatch(r"\(?\s*-?\s*(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\s*\)?", v):
            return INT
        return None

    def field_default(self, t: CType) -> str:
        if t.cat in ("array", "buf") and t.dims:
            return f"field(default_factory=lambda: {self.array_alloc(t, None, FuncCtx(None))})"
        if t.cat == "array":
            return "field(default_factory=list)"
        if t.cat == "struct":
            return f"field(default_factory={py_name(t.struct)})"
        return self.default_value(t)

    @staticmethod
    def top_vars(n: dict) -> list[dict]:
        if n.get("kind") == "VarDecl" and not has(n, "extern"):
            return [n]
        if n.get("kind") == "Namespace":
            out = []
            for c in kids(n):
                out += PyGen.top_vars(c)
            return out
        return []

    def global_var(self, v: dict) -> list[str]:
        ctx = FuncCtx(None)
        return self.declare(v, ctx, "", module=True)

    def stub(self, fn: FuncInfo, reason: str) -> list[str]:
        params = ", ".join(py_name(p) for p in fn.param_names if p) or ""
        msg = f"{fn.base}() from {fn.file.rel}:{fn.line} was not translated: {reason}"
        return [f"def {py_name(fn.base)}({params}{', ' if params else ''}*_args):",
                f"    # CipherLint: {reason}",
                f"    raise NotImplementedError({msg!r})"]

    def fresh(self, prefix: str) -> str:
        self.uid += 1
        return f"_{prefix}{self.uid}"

    # ------------------------------------------------------------ functions
    def function(self, fn: FuncInfo) -> list[str]:
        if fn.variadic:
            raise Unsupported("variadic function")
        ctx = FuncCtx(fn)
        ret_ptr = int(attr(fn.node, "pointer", "0") or 0)
        ctx.ret = self.ctype(fn.return_type, ret_ptr)
        params, entry = [], []
        for p in fn.params:
            pname = p.get("name", "")
            if not pname:
                pname = self.fresh("unused")
            ptr = int(attr(p, "pointer", "0") or 0)
            t = self.ctype(p.get("type", ""), ptr)
            if has(p, "reference") and not has(p, "const") and t.cat in ("int", "char", "float", "str", "unknown"):
                raise Unsupported(f"non-const reference parameter '{pname}'")
            py = py_name(pname)
            ctx.vars[pname] = t
            ctx.names[pname] = py
            default = ""
            if has(p, "default"):
                default = " = " + self.expr_text(attr(p, "default"), ctx)
            params.append(py + default)
            if t.cat == "struct" and not ptr and not has(p, "reference"):
                entry.append(f"    {py} = crt.copy({py})  # struct passed by value")
        body = self.block(fn.body, ctx, "    ")
        glob = sorted({self.global_names.get(n, n) for n in ctx.assigned
                       if (n in self.globals and n not in ctx.vars) or n.startswith("_s_")})
        lines = [f"def {py_name(fn.base)}({', '.join(params)}):"]
        if glob:
            lines.append(f"    global {', '.join(glob)}")
        lines += entry
        lines += body or ["    pass"]
        return lines

    def expr_text(self, text: str, ctx: FuncCtx) -> str:
        v = parse_int(text)
        if v is not None:
            return str(v)
        try:
            return repr(float(text.rstrip("fF")))
        except ValueError:
            pass
        if text.startswith('"'):
            return repr(decode_c_string(text.strip('"')))
        raise Unsupported(f"default argument '{text}'")

    # ------------------------------------------------------------ statements
    def block(self, n: dict | None, ctx: FuncCtx, ind: str) -> list[str]:
        if n is None:
            return []
        items = kids(n) if n.get("kind") in ("Block",) else [n]
        out: list[str] = []
        for s in items:
            out += self.stmt(s, ctx, ind)
        return out

    def body(self, n: dict, ctx: FuncCtx, ind: str) -> list[str]:
        lines = self.block(n, ctx, ind)
        return lines or [ind + "pass"]

    def stmt(self, n: dict, ctx: FuncCtx, ind: str) -> list[str]:
        k = n.get("kind")
        ch = kids(n)
        if k == "Block":
            return self.block(n, ctx, ind)
        if k == "DeclStmt":
            out = []
            for d in ch:
                if d.get("kind") == "VarDecl":
                    out += self.declare(d, ctx, ind)
                elif d.get("kind") in ("Typedef", "Function"):
                    continue
                else:
                    raise Unsupported(f"local {d.get('kind')} declaration")
            return out
        if k == "VarDecl":
            return self.declare(n, ctx, ind)
        if k == "ExprStmt":
            return self.expr_stmt(ch[0], ctx, ind) if ch else []
        if k == "If":
            return self.if_stmt(n, ctx, ind, "if")
        if k == "While":
            c = self.cond(ch[0], ctx)
            ctx.loops.append(None)
            b = self.body(ch[1], ctx, ind + "    ")
            ctx.loops.pop()
            return [f"{ind}while {c}:"] + b
        if k == "DoWhile":
            flag = self.fresh("do")
            ctx.loops.append(None)
            b = self.body(ch[0], ctx, ind + "    ")
            ctx.loops.pop()
            c = self.cond(ch[1], ctx)
            return [f"{ind}{flag} = True", f"{ind}while {flag} or {c}:", f"{ind}    {flag} = False"] + b
        if k == "For":
            return self.for_stmt(n, ctx, ind)
        if k == "ForRange":
            decl, rng, body = ch
            r, rt = self.expr(rng, ctx)
            var = decl.get("name", "")
            et = rt.elem if rt.cat == "array" and rt.elem else (CHAR if rt.cat == "str" else UNKNOWN)
            if rt.cat == "str":
                r = f"(ord(_c) for _c in {r})"
            ctx.vars[var] = et
            ctx.names[var] = py_name(var)
            ctx.loops.append(None)
            b = self.body(body, ctx, ind + "    ")
            ctx.loops.pop()
            return [f"{ind}for {py_name(var)} in {r}:"] + b
        if k == "Switch":
            return self.switch(n, ctx, ind)
        if k == "Return":
            if not ch:
                return [f"{ind}return"]
            e, t = self.expr(ch[0], ctx, hint=ctx.ret)
            if ctx.ret.cat in ("int", "char") and t.cat == "float":
                e = f"crt.int_({e})"
            if ctx.ret.cat == "struct" and ch[0].get("kind") in ("Ident", "Member", "Index"):
                e = f"crt.copy({e})"
            return [f"{ind}return {e}"]
        if k == "Break":
            return [f"{ind}break"]
        if k == "Continue":
            if not ctx.loops:
                raise Unsupported("continue outside a loop")
            step = ctx.loops[-1]
            return ([ind + s for s in step] if step else []) + [f"{ind}continue"]
        if k in ("Empty", "Using", "Include", "Macro", "Directive", "Typedef"):
            return []
        if k == "MacroStmt":
            raise Unsupported(f"macro statement {n.get('name')}")
        if k in ("Goto", "Label"):
            raise Unsupported("goto/labels")
        if k == "Try":
            raise Unsupported("exceptions (try/catch)")
        if k == "Error":
            raise Unsupported("code the parser could not understand")
        raise Unsupported(f"{k} statement")

    def if_stmt(self, n: dict, ctx: FuncCtx, ind: str, kw: str) -> list[str]:
        ch = kids(n)
        out = [f"{ind}{kw} {self.cond(ch[0], ctx)}:"] + self.body(ch[1], ctx, ind + "    ")
        if len(ch) > 2:
            els = ch[2]
            if els.get("kind") == "If":
                out += self.if_stmt(els, ctx, ind, "elif")
            else:
                out += [f"{ind}else:"] + self.body(els, ctx, ind + "    ")
        return out

    def for_stmt(self, n: dict, ctx: FuncCtx, ind: str) -> list[str]:
        init, c, step, body = kids(n)
        rng = self.range_for(init, c, step, body, ctx)
        if rng is not None:
            var, header = rng
            ctx.loops.append(None)
            b = self.body(body, ctx, ind + "    ")
            ctx.loops.pop()
            return [f"{ind}for {var} in {header}:"] + b
        out = self.stmt(init, ctx, ind) if init.get("kind") != "Empty" else []
        step_lines = self.expr_stmt(step, ctx, "") if step.get("kind") != "Empty" else []
        cond = self.cond(c, ctx) if c.get("kind") != "Empty" else "True"
        ctx.loops.append(step_lines)
        b = self.block(body, ctx, ind + "    ")
        ctx.loops.pop()
        b += [ind + "    " + s for s in step_lines]
        return out + [f"{ind}while {cond}:"] + (b or [ind + "    pass"])

    def range_for(self, init, c, step, body, ctx: FuncCtx):
        """for (int i = A; i < B; i += k) -> for i in range(A, B, k) when equivalent."""
        if init.get("kind") != "DeclStmt" or len(kids(init)) != 1:
            return None
        decl = kids(init)[0]
        if decl.get("kind") != "VarDecl" or not kids(decl) or has(decl, "pointer") or has(decl, "array"):
            return None
        var = decl.get("name", "")
        if self.ctype(decl.get("type", "")).cat not in ("int", "char"):
            return None
        if c.get("kind") != "Binary" or c.get("name") not in ("<", "<=", ">", ">=", "!="):
            return None
        lhs, bound = kids(c)
        if unwrap(lhs).get("kind") != "Ident" or unwrap(lhs).get("name") != var:
            return None
        # step
        delta = None
        if step.get("kind") == "Unary" and step.get("name") in ("++", "--") and \
                unwrap(kids(step)[0]).get("name") == var:
            delta = 1 if step.get("name") == "++" else -1
        elif step.get("kind") == "Assign" and step.get("name") in ("+=", "-=") and \
                unwrap(kids(step)[0]).get("name") == var:
            v = parse_int(kids(step)[1].get("value", "")) if kids(step)[1].get("kind") == "Literal" else None
            if v is None or v == 0:
                return None
            delta = v if step.get("name") == "+=" else -v
        if delta is None:
            return None
        written = modified_in(body)
        bound_names = {x.get("name") for x in _walk(bound) if x.get("kind") == "Ident"}
        if var in written or bound_names & written:
            return None
        if any(x.get("kind") == "Call" and callee(x) not in PURE_FUNCS and callee(x) not in ("size", "length")
               for x in _walk(bound)):
            return None
        if any(x.get("kind") in ("Assign", "Unary") and x.get("name") in ("++", "--", "=", "+=", "-=")
               for x in _walk(bound)):
            return None
        op = c.get("name")
        if (delta > 0 and op not in ("<", "<=", "!=")) or (delta < 0 and op not in (">", ">=", "!=")):
            return None
        if op == "!=" and abs(delta) != 1:
            return None
        start, _ = self.expr(kids(decl)[0], ctx)
        ctx.vars[var] = INT
        ctx.names[var] = py_name(var)
        end, _ = self.expr(bound, ctx)
        if op == "<=":
            end = f"{end} + 1"
        elif op == ">=":
            end = f"{end} - 1"
        if delta == 1:
            header = f"range({end})" if start == "0" else f"range({start}, {end})"
        else:
            header = f"range({start}, {end}, {delta})"
        return py_name(var), header

    def switch(self, n: dict, ctx: FuncCtx, ind: str) -> list[str]:
        cond, body = kids(n)
        items = kids(body) if body.get("kind") == "Block" else [body]
        groups: list[tuple[list, bool, list]] = []   # (case values, is_default, statements)
        for it in items:
            if it.get("kind") in ("Case", "Default"):
                if groups and not groups[-1][2]:
                    groups[-1][0].extend([kids(it)[0]] if it.get("kind") == "Case" else [])
                    if it.get("kind") == "Default":
                        groups[-1] = (groups[-1][0], True, groups[-1][2])
                else:
                    groups.append(([kids(it)[0]] if it.get("kind") == "Case" else [], it.get("kind") == "Default", []))
            else:
                if not groups:
                    raise Unsupported("statement before the first case label")
                groups[-1][2].append(it)
        var = self.fresh("sw")
        v, _ = self.expr(cond, ctx)
        out = [f"{ind}{var} = {v}"]
        first = True
        default_lines = None
        for gi, (vals, is_default, stmts) in enumerate(groups):
            stmts = list(stmts)
            ends = bool(stmts) and stmts[-1].get("kind") in ("Break", "Return", "Continue") or \
                (bool(stmts) and stmts[-1].get("kind") == "ExprStmt" and kids(stmts[-1])
                 and kids(stmts[-1])[0].get("kind") == "Call" and callee(kids(stmts[-1])[0]) in ("exit", "abort"))
            if not ends and gi != len(groups) - 1:
                raise Unsupported("switch case falls through into the next case")
            if stmts and stmts[-1].get("kind") == "Break":
                stmts = stmts[:-1]
            if any(x.get("kind") == "Break" for s in stmts for x in _walk_no_loops(s)):
                raise Unsupported("break inside a nested statement of a switch case")
            ctx.loops.append(ctx.loops[-1] if ctx.loops else None)
            lines = []
            for s in stmts:
                lines += self.stmt(s, ctx, ind + "    ")
            ctx.loops.pop()
            lines = lines or [ind + "    pass"]
            if is_default and not vals:
                default_lines = lines
                continue
            test = " or ".join(f"{var} == {self.expr(x, ctx)[0]}" for x in vals)
            if is_default:
                default_lines = lines
            out += [f"{ind}{'if' if first else 'elif'} {test}:"] + lines
            first = False
        if default_lines is not None:
            if first:
                out += default_lines and [l[4:] if l.startswith(ind + "    ") else l for l in default_lines]
            else:
                out += [f"{ind}else:"] + default_lines
        return out

    # ------------------------------------------------------------ declarations
    def array_alloc(self, t: CType, init: dict | None, ctx: FuncCtx) -> str:
        dims: list[str] = []
        cur = t
        while cur.cat in ("array", "buf") and cur.dims:
            dims.append(cur.dims[0])
            if cur.cat == "buf":
                break
            cur = cur.elem  # type: ignore[assignment]
        leaf = cur
        dim_code = []
        for d in dims:
            if d.strip() == "":
                dim_code.append("None")
            else:
                dim_code.append(self.expr(self.parse_dim(d), ctx)[0] if not d.strip().isdigit() else d.strip())
        if t.cat == "buf":
            if init is not None and init.get("kind") == "Literal" and attr(init, "lit") == "string":
                s = decode_c_string(init.get("value", ""))
                return f"crt.buf({s!r}{', ' + dim_code[0] if dim_code[0] != 'None' else ''})"
            if init is not None and init.get("kind") == "InitList" and all(
                    is_zero(x) for x in kids(init)):
                return f"bytearray({dim_code[0]})"
            if init is not None:
                raise Unsupported("char array initialiser")
            return f"bytearray({dim_code[0]})"
        if leaf.cat == "buf":     # array of char buffers: char names[3][16]
            n = leaf.dims[0]
            default = f"lambda: bytearray({n})"
            init_code = "None"
            if init is not None:
                elems = []
                for x in kids(init):
                    if x.get("kind") == "Literal" and attr(x, "lit") == "string":
                        elems.append(f"crt.buf({decode_c_string(x.get('value', ''))!r}, {n})")
                    else:
                        raise Unsupported("char matrix initialiser")
                init_code = "[" + ", ".join(elems) + "]"
            return f"crt.ndarray([{', '.join(dim_code)}], {init_code}, {default})"
        default = {"int": "0", "char": "0", "float": "0.0", "str": '""'}.get(leaf.cat)
        if leaf.cat == "struct":
            default = py_name(leaf.struct)
        if default is None:
            default = "None"
        init_code = self.init_list(init, ctx, leaf) if init is not None else "None"
        if init is None and len(dims) == 1 and leaf.cat in ("int", "char", "float") and dim_code[0] != "None":
            return f"[{default}] * {dim_code[0]}"
        return f"crt.ndarray([{', '.join(dim_code)}], {init_code}, {default})"

    @staticmethod
    def parse_dim(text: str) -> dict:
        t = text.strip()
        if re.fullmatch(r"[A-Za-z_]\w*", t):
            return {"kind": "Ident", "name": t}
        raise Unsupported(f"array dimension '{text}'")

    def init_list(self, n: dict, ctx: FuncCtx, leaf: CType) -> str:
        if n.get("kind") != "InitList":
            e, _ = self.expr(n, ctx, hint=leaf)
            return e
        parts = []
        for x in kids(n):
            if x.get("kind") == "InitList":
                if leaf.cat == "struct" and not any(y.get("kind") == "InitList" for y in kids(x)):
                    parts.append(self.struct_init(leaf, x, ctx))
                else:
                    parts.append(self.init_list(x, ctx, leaf))
            elif x.get("kind") == "Designator":
                raise Unsupported("designated array initialiser")
            else:
                parts.append(self.expr(x, ctx, hint=leaf)[0])
        return "[" + ", ".join(parts) + "]"

    def struct_init(self, t: CType, n: dict, ctx: FuncCtx) -> str:
        fields = list(self.records.get(t.struct, {}).items())
        args = []
        for i, x in enumerate(kids(n)):
            if x.get("kind") == "Designator":
                ft = self.records.get(t.struct, {}).get(x.get("name", ""), UNKNOWN)
                val = kids(x)[0]
                code = self.struct_init(ft, val, ctx) if val.get("kind") == "InitList" and ft.cat == "struct" \
                    else self.init_list(val, ctx, ft.elem or ft) if val.get("kind") == "InitList" \
                    else self.expr(val, ctx, hint=ft)[0]
                args.append(f"{py_name(x.get('name', ''))}={code}")
            else:
                ft = fields[i][1] if i < len(fields) else UNKNOWN
                if x.get("kind") == "InitList":
                    code = self.struct_init(ft, x, ctx) if ft.cat == "struct" else \
                        self.array_alloc(ft, x, ctx) if ft.cat in ("array", "buf") else self.init_list(x, ctx, ft)
                elif ft.cat == "buf" and x.get("kind") == "Literal":
                    code = self.array_alloc(ft, x, ctx)
                else:
                    code = self.expr(x, ctx, hint=ft)[0]
                args.append(code)
        return f"{py_name(t.struct)}({', '.join(args)})"

    def declare(self, v: dict, ctx: FuncCtx, ind: str, module: bool = False) -> list[str]:
        name = v.get("name", "")
        if has(v, "bindings"):
            raise Unsupported("structured bindings")
        dims = [d for d in attr(v, "array_dims").split(";")] if has(v, "array") else []
        ptr = int(attr(v, "pointer", "0") or 0)
        t = self.ctype(v.get("type", ""), ptr, dims or None)
        ch = kids(v)
        init = ch[0] if ch else None
        if has(v, "reference"):
            if t.cat in ("int", "char", "float", "str", "unknown"):
                raise Unsupported(f"reference variable '{name}'")
        if t.cat == "unknown" and init is not None:
            _, it = self.expr(init, ctx)
            t = it
        if has(v, "static") and not module and ctx.fn is not None:
            mangled = f"_s_{ctx.fn.base}_{name}"
            value = self.init_value(t, v, init, FuncCtx(None))
            self.statics.append(f"{mangled} = {value}")
            ctx.vars[name] = t
            ctx.names[name] = mangled
            ctx.assigned.add(mangled)
            return []
        py = py_name(name)
        if not module:
            ctx.vars[name] = t
            ctx.names[name] = py
        value = self.init_value(t, v, init, ctx)
        note = "  # uninitialised in C" if init is None and not dims and t.cat in ("int", "char", "float") \
            and attr(v, "scope") == "local" else ""
        return [f"{ind}{py} = {value}{note}"]

    def init_value(self, t: CType, v: dict, init: dict | None, ctx: FuncCtx) -> str:
        style = attr(v, "init")
        args = kids(v)
        if t.cat in ("array", "buf") and t.dims:
            return self.array_alloc(t, init, ctx)
        if t.cat == "struct":
            if init is None:
                return f"{py_name(t.struct)}()"
            if init.get("kind") == "InitList":
                return self.struct_init(t, init, ctx)
            if init.get("kind") == "Unary" and init.get("name") == "&":
                return self.expr(kids(init)[0], ctx)[0]          # Point* p = &q  -> alias
            e, et = self.expr(init, ctx, hint=t)
            if init.get("kind") in ("Ident", "Member", "Index") and not attr(v, "pointer"):
                return f"crt.copy({e})"
            return e
        if t.cat == "array" and style == "ctor":            # std::vector<int> v(n[, x])
            elem = t.elem or INT
            if len(args) == 1:
                n, _ = self.expr(args[0], ctx)
                return f"[{self.default_value(elem)}] * {n}" if elem.cat in ("int", "char", "float", "str") \
                    else f"[{self.default_value(elem)} for _ in range({n})]"
            if len(args) == 2:
                n, _ = self.expr(args[0], ctx)
                x, _ = self.expr(args[1], ctx)
                return f"[{x}] * {n}" if elem.cat in ("int", "char", "float", "str") else \
                    f"[crt.copy({x}) for _ in range({n})]"
            raise Unsupported("vector constructor")
        if t.cat == "array" and init is not None and init.get("kind") == "InitList":
            return self.init_list(init, ctx, t.elem or INT)
        if t.cat == "str" and style == "ctor":
            if len(args) == 1:
                return self.expr(args[0], ctx)[0]
            if len(args) == 2:
                n, _ = self.expr(args[0], ctx)
                c, _ = self.expr(args[1], ctx)
                return f"(chr({c}) * {n})"
            raise Unsupported("string constructor")
        if init is None:
            if t.cat == "array" and not t.dims:
                return "[]" if "vector" in v.get("type", "") else "None"
            if t.cat == "buf":
                return "None"
            return self.default_value(t)
        if style == "ctor" and len(args) > 1:
            raise Unsupported("constructor-style initialisation")
        e, et = self.expr(init, ctx, hint=t)
        if t.cat in ("int", "char") and et.cat == "float":
            e = f"crt.int_({e})"
        if t.cat == "char" and et.cat == "int" and not is_literal_node(init):
            e = f"crt.char({e})"
        return e

    # ------------------------------------------------------------ expression statements
    def expr_stmt(self, e: dict, ctx: FuncCtx, ind: str) -> list[str]:
        k = e.get("kind")
        ch = kids(e)
        if k == "Binary" and e.get("name") == ",":
            return self.expr_stmt(ch[0], ctx, ind) + self.expr_stmt(ch[1], ctx, ind)
        if k == "Binary" and e.get("name") == "<<" and self.stream_root(e) in ("cout", "cerr", "clog"):
            return [ind + self.cout(e, ctx)]
        if k == "Binary" and e.get("name") == ">>" and self.stream_root(e) == "cin":
            return self.cin(e, ctx, ind)
        if k == "Unary" and e.get("name") in ("++", "--"):
            if self.expr(ch[0], ctx)[1].cat not in ("int", "char", "float", "unknown"):
                raise Unsupported("pointer arithmetic")
            lhs = self.lvalue(ch[0], ctx)
            return [f"{ind}{lhs} {'+=' if e.get('name') == '++' else '-='} 1"]
        if k == "Assign":
            return self.assign_stmt(e, ctx, ind)
        if k == "Call":
            name = callee(e)
            args = call_args(e)
            member = kids(e)[0].get("kind") == "Member" if kids(e) else False
            if not member:
                if name == "scanf":
                    return self.scanf(e, ctx, ind)
                if name == "swap" and len(args) == 2 and (name not in self.funcs or
                                                          kids(e)[0].get("name", "").startswith("std::")):
                    a, b = self.lvalue(args[0], ctx), self.lvalue(args[1], ctx)
                    return [f"{ind}{a}, {b} = {b}, {a}"]
                if name == "getline" and len(args) == 2 and base_name(args[0].get("name", "")) == "cin":
                    return [f"{ind}{self.lvalue(args[1], ctx)} = crt.getline()"]
                if name == "free":
                    return [f"{ind}pass  # free({self.expr(args[0], ctx)[0] if args else ''})"]
                if name in ("strcpy", "strcat") and len(args) == 2:
                    dt = self.expr(args[0], ctx)[1]
                    if dt.cat == "str":
                        dst = self.lvalue(args[0], ctx)
                        src, _ = self.expr(args[1], ctx)
                        return [f"{ind}{dst} {'=' if name == 'strcpy' else '+='} crt.cstr({src})"]
            else:
                obj_node = kids(kids(e)[0])[0]
                ot = self.expr(obj_node, ctx)[1]
                if ot.cat == "str" and name in ("append", "push_back", "clear", "pop_back", "insert"):
                    o = self.lvalue(obj_node, ctx)
                    if name == "clear":
                        return [f"{ind}{o} = \"\""]
                    if name == "pop_back":
                        return [f"{ind}{o} = {o}[:-1]"]
                    if name in ("append", "push_back") and args:
                        a, at = self.expr(args[0], ctx)
                        return [f"{ind}{o} += {'chr(' + a + ')' if at.cat == 'char' else a}"]
        code, _ = self.expr(e, ctx)
        return [ind + code]

    def assign_stmt(self, e: dict, ctx: FuncCtx, ind: str) -> list[str]:
        lhs_node, rhs_node = kids(e)
        op = e.get("name")
        pre: list[str] = []
        if rhs_node.get("kind") == "Assign":        # a = b = c
            pre = self.assign_stmt(rhs_node, ctx, ind)
            rhs_node = kids(rhs_node)[0]
        lt = self.expr(lhs_node, ctx)[1] if lhs_node.get("kind") != "Ident" or \
            lhs_node.get("name") in ctx.vars or lhs_node.get("name") in self.globals else UNKNOWN
        lhs = self.lvalue(lhs_node, ctx)
        rhs, rt = self.expr(rhs_node, ctx, hint=lt)
        if op == "=":
            if lt.cat in ("int", "char") and rt.cat == "float":
                rhs = f"crt.int_({rhs})"
            if lt.cat == "struct" and rhs_node.get("kind") in ("Ident", "Member", "Index") and rt.cat == "struct" \
                    and not self.is_pointer_var(lhs_node, ctx):
                rhs = f"crt.copy({rhs})"
            if lt.cat == "str" and lhs_node.get("kind") == "Index":
                raise Unsupported("assignment to a character of an immutable string")
            return pre + [f"{ind}{lhs} = {rhs}"]
        bop = op[:-1]
        if lt.cat in ("array", "buf", "ptr", "struct", "file"):
            raise Unsupported("pointer arithmetic")
        if lt.cat == "str":
            if bop != "+" or rt.cat not in ("str", "char"):
                raise Unsupported("pointer arithmetic on a string" if rt.numeric else f"'{op}' on a string")
            return pre + [f"{ind}{lhs} += {'chr(' + rhs + ')' if rt.cat == 'char' else rhs}"]
        is_float = lt.cat == "float" or rt.cat == "float"
        if bop == "/" and not is_float:
            return pre + [f"{ind}{lhs} = crt.idiv({lhs}, {rhs})"]
        if bop == "%" and not is_float:
            return pre + [f"{ind}{lhs} = crt.imod({lhs}, {rhs})"]
        if bop == "%":
            return pre + [f"{ind}{lhs} = math.fmod({lhs}, {rhs})"]
        if lt.cat in ("int", "char") and rt.cat == "float":
            return pre + [f"{ind}{lhs} = crt.int_({lhs} {bop} {rhs})"]
        return pre + [f"{ind}{lhs} {bop}= {rhs}"]

    def is_pointer_var(self, n: dict, ctx: FuncCtx) -> bool:
        if n.get("kind") != "Ident" or ctx.fn is None:
            return False
        sym = ctx.fn.file.find_symbol(n.get("name", ""), ctx.fn)
        return bool(sym and sym.get("pointer"))

    def lvalue(self, n: dict, ctx: FuncCtx) -> str:
        k = n.get("kind")
        if k == "Ident":
            name = n.get("name", "")
            if name in ctx.names:
                py = ctx.names[name]
                ctx.assigned.add(py if py.startswith("_s_") else name)
                return py
            if name in self.globals:
                ctx.assigned.add(name)
                return self.global_names[name]
            raise Unsupported(f"assignment to unknown name '{name}'")
        if k == "Index":
            bt = self.expr(kids(n)[0], ctx)[1]
            if bt.cat == "str":
                raise Unsupported("writing into an immutable string")
            return self.expr(n, ctx)[0] if bt.cat != "str" else ""
        if k == "Member":
            return self.expr(n, ctx)[0]
        if k == "Unary" and n.get("name") == "*":
            inner, it = self.expr(kids(n)[0], ctx)
            if it.cat in ("array", "buf"):
                return f"{inner}[0]"
            if it.cat == "struct":
                return inner
        raise Unsupported(f"assignment target {k}")

    @staticmethod
    def stream_root(e: dict) -> str:
        cur = e
        while cur.get("kind") == "Binary" and cur.get("name") in ("<<", ">>") and kids(cur):
            cur = kids(cur)[0]
        return base_name(cur.get("name", "")) if cur.get("kind") == "Ident" else ""

    def cout(self, e: dict, ctx: FuncCtx) -> str:
        items = []
        cur = e
        while cur.get("kind") == "Binary" and cur.get("name") == "<<":
            items.append(kids(cur)[1])
            cur = kids(cur)[0]
        stream = {"cout": "sys.stdout", "cerr": "sys.stderr", "clog": "sys.stderr"}[base_name(cur.get("name", ""))]
        parts = []
        for x in reversed(items):
            if x.get("kind") == "Ident" and base_name(x.get("name", "")) in ("endl", "ends"):
                parts.append('"\\n"' if base_name(x.get("name", "")) == "endl" else '"\\0"')
                continue
            if x.get("kind") == "Ident" and base_name(x.get("name", "")) == "flush":
                continue
            if (x.get("kind") == "Call" and callee(x) in ("setprecision", "setw", "setfill")) or \
                    (x.get("kind") == "Ident" and base_name(x.get("name", "")) in ("fixed", "scientific", "hex", "dec", "boolalpha")):
                raise Unsupported("iostream manipulators")
            code, t = self.expr(x, ctx)
            parts.append(f"chr({code})" if t.cat == "char" else code)
        return f"crt.cout({stream}, {', '.join(parts)})"

    def cin(self, e: dict, ctx: FuncCtx, ind: str) -> list[str]:
        targets = []
        cur = e
        while cur.get("kind") == "Binary" and cur.get("name") == ">>":
            targets.append(kids(cur)[1])
            cur = kids(cur)[0]
        out = []
        for x in reversed(targets):
            t = self.expr(x, ctx)[1]
            lv = self.lvalue(x, ctx)
            if t.cat == "float":
                out.append(f"{ind}{lv} = crt.read_float()")
            elif t.cat == "char":
                out.append(f"{ind}{lv} = crt.read_char()")
            elif t.cat == "str":
                out.append(f"{ind}{lv} = crt.read_word()")
            elif t.cat == "buf":
                out.append(f"{ind}crt.strcpy({lv}, crt.read_word())")
            else:
                out.append(f"{ind}{lv} = crt.read_int()")
        return out

    def scanf(self, e: dict, ctx: FuncCtx, ind: str) -> list[str]:
        args = call_args(e)
        if not args or args[0].get("kind") != "Literal":
            raise Unsupported("scanf with a non-literal format")
        fmt = repr(decode_c_string(args[0].get("value", "")))
        tmp = self.fresh("in")
        out = [f"{ind}{tmp} = crt.scanf({fmt})"]
        for i, a in enumerate(args[1:]):
            if a.get("kind") == "Unary" and a.get("name") == "&":
                out.append(f"{ind}{self.lvalue(kids(a)[0], ctx)} = {tmp}[{i}]")
            else:
                code, t = self.expr(a, ctx)
                if t.cat != "buf":
                    raise Unsupported("scanf target")
                out.append(f"{ind}crt.strcpy({code}, {tmp}[{i}])")
        return out

    # ------------------------------------------------------------ expressions
    def cond(self, n: dict, ctx: FuncCtx) -> str:
        code, t = self.expr(n, ctx, cond=True)
        if t.cat in ("ptr", "file") or (t.cat in ("buf", "array", "struct") and n.get("kind") == "Ident"):
            return f"({code} is not None)"
        if t.cat == "str" and n.get("kind") == "Ident":
            return f"({code} is not None)"
        return strip_parens(code)

    def ident(self, n: dict, ctx: FuncCtx) -> tuple[str, CType]:
        name = n.get("name", "")
        base = base_name(name)
        if name in ctx.names:
            return ctx.names[name], ctx.vars.get(name, UNKNOWN)
        if name in self.globals:
            return self.global_names[name], self.globals[name]
        if name in self.enums:
            return self.enums[name], INT
        if name in self.macros:
            t = self.macro_type(name)
            if t is None:
                raise Unsupported(f"macro '{name}' cannot be translated")
            return py_name(name), t
        if base in KNOWN_CONSTANTS:
            return KNOWN_CONSTANTS[base]
        if base in self.funcs:
            return py_name(base), UNKNOWN
        raise Unsupported(f"unknown identifier '{name}'")

    def expr(self, n: dict, ctx: FuncCtx, cond: bool = False, hint: CType | None = None) -> tuple[str, CType]:
        k = n.get("kind")
        ch = kids(n)
        if k == "Literal":
            lit = attr(n, "lit")
            v = n.get("value", "")
            if lit == "int":
                return str(parse_int(v) or 0), INT
            if lit == "float":
                return repr(float(v.rstrip("fFlL"))), FLOAT
            if lit == "char":
                body = decode_c_string(v[v.find("'") + 1:-1])
                code = ord(body[0]) if body else 0
                # keep printable characters readable: 'a' -> ord('a'), '\0' -> 0
                return (f"ord({body[0]!r})" if body and 32 <= code < 127 else str(code)), CHAR
            if lit == "bool":
                return ("True" if v == "true" else "False"), INT
            if lit == "null":
                return "None", PTR
            if has(n, "has_macro"):
                raise Unsupported("string literal with embedded macro")
            return repr(decode_c_string(v)), STR
        if k == "Ident":
            return self.ident(n, ctx)
        if k == "Binary":
            return self.binary(n, ctx, cond)
        if k == "Unary":
            return self.unary(n, ctx, cond)
        if k == "Assign":
            lhs = ch[0]
            if lhs.get("kind") != "Ident":
                raise Unsupported("assignment inside an expression")
            name = self.lvalue(lhs, ctx)
            lt = self.expr(lhs, ctx)[1]
            rhs, rt = self.expr(ch[1], ctx, hint=lt)
            op = n.get("name")
            if op != "=":
                bop = op[:-1]
                if bop == "/" and lt.cat != "float" and rt.cat != "float":
                    rhs = f"crt.idiv({name}, {rhs})"
                elif bop == "%" and lt.cat != "float":
                    rhs = f"crt.imod({name}, {rhs})"
                else:
                    rhs = f"{name} {bop} {rhs}"
            return f"({name} := {rhs})", lt
        if k == "Ternary":
            c = self.cond(ch[0], ctx)
            a, at = self.expr(ch[1], ctx, hint=hint)
            b, bt = self.expr(ch[2], ctx, hint=hint)
            t = FLOAT if FLOAT in (at, bt) else at if at.cat != "unknown" else bt
            return f"({a} if {c} else {b})", t
        if k == "Call":
            return self.call(n, ctx, hint)
        if k == "Index":
            b, bt = self.expr(ch[0], ctx)
            i, _ = self.expr(ch[1], ctx)
            if bt.cat == "str":
                return f"crt.ch({b}, {i})", CHAR
            if bt.cat == "buf":
                return f"{b}[{i}]", CHAR
            if bt.cat == "array":
                return f"{b}[{i}]", bt.elem or UNKNOWN
            if bt.cat == "unknown":
                return f"{b}[{i}]", UNKNOWN
            raise Unsupported(f"indexing a value of type {bt.cat}")
        if k == "Member":
            o, ot = self.expr(ch[0], ctx)
            fname = n.get("name", "")
            if ot.cat == "struct":
                ft = self.records.get(ot.struct, {}).get(fname)
                if ft is None:
                    raise Unsupported(f"unknown field '{fname}'")
                return f"{o}.{py_name(fname)}", ft
            raise Unsupported(f"member access on {ot.cat}")
        if k == "Cast":
            return self.cast(n, ctx)
        if k == "Sizeof":
            return self.sizeof(n, ctx)
        if k == "InitList" and hint is not None:
            if hint.cat == "struct":
                return self.struct_init(hint, n, ctx), hint
            if hint.cat == "array":
                return self.init_list(n, ctx, hint.elem or INT), hint
        raise Unsupported(f"{k} expression")

    def binary(self, n: dict, ctx: FuncCtx, cond: bool) -> tuple[str, CType]:
        op = n.get("name")
        l, r = kids(n)
        if op in ("&&", "||"):
            a = self.cond(l, ctx)
            b = self.cond(r, ctx)
            pyop = "and" if op == "&&" else "or"
            code = f"({a} {pyop} {b})"
            return (code, INT) if cond else (f"(1 if {code} else 0)", INT)
        if op == ",":
            raise Unsupported("comma operator inside an expression")
        a, at = self.expr(l, ctx)
        b, bt = self.expr(r, ctx)
        if op in ("==", "!=") and (at.cat == "ptr" or bt.cat == "ptr"):
            other = b if at.cat == "ptr" else a
            return f"({other} {'is' if op == '==' else 'is not'} None)", INT
        if op in ("==", "!=", "<", ">", "<=", ">="):
            if (at.cat == "str") != (bt.cat == "str") and "str" in (at.cat, bt.cat) and \
                    not (at.cat in ("buf",) or bt.cat in ("buf",)):
                raise Unsupported("comparison between a string and a number")
            return f"({a} {op} {b})", INT
        if at.cat == "str" or bt.cat == "str":
            if op == "+" and at.cat == "str" and bt.cat == "str":
                return f"({a} + {b})", STR
            if op == "+" and at.cat == "str" and bt.cat == "char":
                return f"({a} + chr({b}))", STR
            raise Unsupported("pointer arithmetic on strings")
        if at.cat in ("array", "buf", "struct", "ptr") or bt.cat in ("array", "buf", "struct", "ptr"):
            raise Unsupported("pointer arithmetic")
        is_float = at.cat == "float" or bt.cat == "float"
        t = FLOAT if is_float else INT
        if op == "/":
            if is_float:
                return f"({a} / {b})", FLOAT
            if at.cat == "unknown" or bt.cat == "unknown":
                return f"crt.idiv({a}, {b})", UNKNOWN
            return f"crt.idiv({a}, {b})", INT
        if op == "%":
            return (f"math.fmod({a}, {b})", FLOAT) if is_float else (f"crt.imod({a}, {b})", INT)
        if op in ("<<", ">>", "&", "|", "^") and is_float:
            raise Unsupported("bitwise operator on a floating value")
        if at.cat == "unknown" and bt.cat == "unknown":
            t = UNKNOWN
        return f"({a} {op} {b})", t

    def unary(self, n: dict, ctx: FuncCtx, cond: bool) -> tuple[str, CType]:
        op = n.get("name")
        inner = kids(n)[0]
        if op == "!":
            c = self.cond(inner, ctx)
            return (f"(not {c})", INT) if cond else (f"(0 if {c} else 1)", INT)
        if op == "&":
            code, t = self.expr(inner, ctx)
            if t.cat in ("struct", "array", "buf") and inner.get("kind") == "Ident":
                return code, t
            raise Unsupported("address-of operator")
        if op == "*":
            code, t = self.expr(inner, ctx)
            if t.cat in ("array",):
                return f"{code}[0]", t.elem or UNKNOWN
            if t.cat in ("buf", "str"):
                return f"crt.ch({code}, 0)", CHAR
            if t.cat == "struct":
                return code, t
            raise Unsupported("pointer dereference")
        if op in ("++", "--"):
            if inner.get("kind") != "Ident":
                raise Unsupported(f"{op} on a non-variable inside an expression")
            t = self.expr(inner, ctx)[1]
            if t.cat not in ("int", "char", "float", "unknown"):
                raise Unsupported("pointer arithmetic")
            name = self.lvalue(inner, ctx)
            d = "+" if op == "++" else "-"
            if has(n, "postfix"):
                return f"(({name} := {name} {d} 1) {'-' if d == '+' else '+'} 1)", t
            return f"({name} := {name} {d} 1)", t
        code, t = self.expr(inner, ctx)
        if t.cat not in ("int", "char", "float", "unknown"):
            raise Unsupported(f"unary {op} on {t.cat}")
        if op == "-":
            return f"(-{code})", INT if t.cat == "char" else t
        if op == "+":
            return code, t
        if op == "~":
            return f"(~{code})", INT
        raise Unsupported(f"unary operator {op}")

    def cast(self, n: dict, ctx: FuncCtx) -> tuple[str, CType]:
        ty = n.get("type", "")
        stars = ty.count("*")
        inner = kids(n)[-1] if kids(n) else None
        if inner is None:
            raise Unsupported("empty cast")
        target = self.ctype(ty.replace("*", " "), stars)
        if inner.get("kind") == "Call" and callee(inner) in ("malloc", "calloc", "realloc"):
            return self.alloc(inner, target, ctx)
        code, t = self.expr(inner, ctx, hint=target)
        if stars:
            return code, target if t.cat in ("unknown", "ptr") else t
        if target.cat == "void":
            return code, VOID
        if target.cat == "int":
            if "bool" in ty:
                return f"(1 if {code} else 0)", INT
            return (f"crt.int_({code})", INT) if t.cat in ("float", "unknown") else (code, INT)
        if target.cat == "char":
            return f"crt.char({code})", CHAR
        if target.cat == "float":
            return f"float({code})", FLOAT
        return code, t

    def alloc(self, call: dict, target: CType, ctx: FuncCtx) -> tuple[str, CType]:
        name = callee(call)
        args = call_args(call)
        elem = target.elem if target.cat == "array" else (CHAR if target.cat in ("buf", "str") else target)
        if name == "calloc" and len(args) == 2:
            count, _ = self.expr(args[0], ctx)
        elif name == "malloc" and args:
            size = unwrap(args[0])
            count = None
            if size.get("kind") == "Binary" and size.get("name") == "*":
                a, b = kids(size)
                if unwrap(b).get("kind") == "Sizeof":
                    count = self.expr(a, ctx)[0]
                elif unwrap(a).get("kind") == "Sizeof":
                    count = self.expr(b, ctx)[0]
            elif size.get("kind") == "Sizeof" and target.cat == "struct":
                return f"{py_name(target.struct)}()", target
            elif elem is not None and elem.cat == "char":
                count = self.expr(size, ctx)[0]
            if count is None:
                raise Unsupported("malloc size is not 'n * sizeof(T)'")
        else:
            raise Unsupported(f"{name}()")
        if target.cat in ("buf", "str") or (elem is not None and elem.cat == "char"):
            return f"bytearray({count})", BUF
        if elem is not None and elem.cat == "struct":
            return f"[{py_name(elem.struct)}() for _ in range({count})]", target
        return f"[{self.default_value(elem or INT)}] * ({count})", target

    def sizeof(self, n: dict, ctx: FuncCtx) -> tuple[str, CType]:
        if n.get("type"):
            ty = n["type"]
            t = self.ctype(ty.replace("*", " "), ty.count("*"))
            size = 8 if "*" in ty else self.sizeof_type(t)
            if "char" in ty and "*" not in ty:
                size = 1
            if "int" in ty.split() and "*" not in ty and "long" not in ty:
                size = 4
        else:
            inner = kids(n)[0]
            _, t = self.expr(inner, ctx)
            size = self.sizeof_type(t)
        if size is None:
            raise Unsupported("sizeof of this type")
        return str(size), INT

    def call(self, n: dict, ctx: FuncCtx, hint: CType | None) -> tuple[str, CType]:
        fnode = kids(n)[0]
        args = call_args(n)
        name = callee(n)
        if fnode.get("kind") == "Member":
            return self.member_call(n, fnode, args, ctx)
        if fnode.get("kind") != "Ident":
            raise Unsupported("call through a function pointer expression")
        if name in self.funcs and self.funcs[name] is not None and not (fnode.get("name", "").startswith("std::")):
            target = self.funcs[name]
            vals = []
            for i, a in enumerate(args):
                pt = None
                if i < len(target.params):
                    p = target.params[i]
                    pt = self.ctype(p.get("type", ""), int(attr(p, "pointer", "0") or 0))
                vals.append(self.expr(a, ctx, hint=pt)[0])
            rt = self.ctype(target.return_type, int(attr(target.node, "pointer", "0") or 0))
            return f"{py_name(name)}({', '.join(vals)})", rt
        return self.library(name, args, ctx, hint)

    def library(self, name: str, args: list, ctx: FuncCtx, hint: CType | None) -> tuple[str, CType]:
        def a(i: int) -> str:
            return self.expr(args[i], ctx)[0]

        def all_args(start: int = 0) -> str:
            return ", ".join(self.expr(x, ctx)[0] for x in args[start:])

        if name in ("printf", "puts", "putchar"):
            return f"crt.{name}({all_args()})", INT
        if name == "fprintf":
            return f"crt.fprintf({all_args()})", INT
        if name in ("sprintf", "snprintf"):
            return f"crt.{name}({all_args()})", INT
        if name == "fputs" and len(args) == 2:
            return f"{a(1)}.write(crt.cstr({a(0)}))", INT
        if name == "getchar":
            return "crt.getchar()", INT
        if name == "gets" and len(args) == 1:
            return f"crt.fgets({a(0)}, len({a(0)}) + 1, None, True)", BUF
        if name == "system" and len(args) == 1:
            return f"crt.system({a(0)})", INT
        if name == "strcspn" and len(args) == 2:
            return f"crt.strcspn({a(0)}, {a(1)})", INT
        if name == "fopen" and len(args) == 2:
            return f"crt.fopen({a(0)}, {a(1)})", CType("file")
        if name == "fclose" and len(args) == 1:
            return f"crt.fclose({a(0)})", INT
        if name in ("fputc", "putc") and len(args) == 2:
            return f"crt.fputc({a(0)}, {a(1)})", INT
        if name in ("fgetc", "getc") and len(args) == 1:
            return f"crt.fgetc({a(0)})", INT
        if name == "fgets" and len(args) == 3:
            return f"crt.fgets({a(0)}, {a(1)}, {a(2)})", BUF
        if name in ("scanf", "sscanf", "fscanf"):
            raise Unsupported(f"{name}() used inside an expression (only as a statement)")
        if name in ("strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strncat", "atoi", "atol"):
            rt = BUF if name in ("strcpy", "strncpy", "strcat", "strncat") else INT
            return f"crt.{'atoi' if name == 'atol' else name}({all_args()})", rt
        if name == "atof":
            return f"crt.atof({a(0)})", FLOAT
        if name in ("memset", "memcpy", "memmove") and len(args) == 3:
            dt = self.expr(args[0], ctx)[1]
            size = self.sizeof_type(dt.elem) if dt.cat == "array" and dt.elem else 1
            n = a(2)
            count = n if size in (1, None) else f"crt.idiv({n}, {size})"
            fn = "memset" if name == "memset" else "memcpy"
            return f"crt.{fn}({a(0)}, {a(1)}, {count})", dt
        if name in MATH_FUNCS:
            fn = "round" if name == "round" else name
            if name == "cbrt":
                return f"math.copysign(abs({a(0)}) ** (1.0 / 3.0), {a(0)})", FLOAT
            return (f"float(round({a(0)}))" if fn == "round" else f"math.{fn}({all_args()})"), FLOAT
        if name in ("abs", "labs", "llabs"):
            return f"abs({a(0)})", INT
        if name in ("fmin", "fmax"):
            return f"{name[1:]}({all_args()})", FLOAT
        if name in ("min", "max"):
            ts = [self.expr(x, ctx)[1] for x in args]
            return f"{name}({all_args()})", FLOAT if FLOAT in ts else INT
        if name in CTYPE_FUNCS:
            return f"crt.{name}({a(0)})", CHAR if name in ("toupper", "tolower") else INT
        if name == "rand":
            return "crt.rand()", INT
        if name == "srand":
            return f"crt.srand({a(0)})", VOID
        if name == "time":
            return "crt.time()", INT
        if name in ("exit", "abort", "_exit"):
            return f"crt.exit({a(0) if args else '1'})", VOID
        if name in ("malloc", "calloc"):
            return self.alloc({"kind": "Call", "name": name, "children": [{"kind": "Ident"}] + args},
                              hint or CType("array", elem=INT), ctx)
        if name == "free":
            return f"crt.free({a(0)})", VOID
        if name == "assert":
            return f"crt.free(None) if {self.cond(args[0], ctx)} else crt.exit(3)", VOID
        if name == "to_string":
            v, t = self.expr(args[0], ctx)
            return (f"('%f' % {v})" if t.cat == "float" else f"str({v})"), STR
        if name in ("stoi", "stol"):
            return f"crt.atoi({a(0)})", INT
        if name in ("stod", "stof"):
            return f"crt.atof({a(0)})", FLOAT
        if name == "swap":
            raise Unsupported("std::swap inside an expression")
        raise Unsupported(f"call to unknown function {name}()")

    def member_call(self, n: dict, fnode: dict, args: list, ctx: FuncCtx) -> tuple[str, CType]:
        obj_node = kids(fnode)[0]
        o, ot = self.expr(obj_node, ctx)
        m = fnode.get("name", "")
        vals = [self.expr(x, ctx)[0] for x in args]
        if ot.cat == "array":
            if m in ("push_back", "emplace_back"):
                return f"{o}.append({vals[0]})", VOID
            if m == "pop_back":
                return f"{o}.pop()", VOID
            if m == "size":
                return f"len({o})", INT
            if m == "empty":
                return f"(len({o}) == 0)", INT
            if m == "clear":
                return f"{o}.clear()", VOID
            if m == "back":
                return f"{o}[-1]", ot.elem or UNKNOWN
            if m == "front":
                return f"{o}[0]", ot.elem or UNKNOWN
            if m == "at":
                return f"{o}[{vals[0]}]", ot.elem or UNKNOWN
        if ot.cat == "str":
            if m in ("size", "length"):
                return f"len({o})", INT
            if m == "empty":
                return f"(len({o}) == 0)", INT
            if m in ("c_str", "data"):
                return o, STR
            if m == "at":
                return f"crt.ch({o}, {vals[0]})", CHAR
            if m == "substr":
                if len(vals) == 1:
                    return f"{o}[{vals[0]}:]", STR
                return f"{o}[{vals[0]}:{vals[0]} + {vals[1]}]", STR
            if m == "find" and len(vals) == 1:
                return f"crt.find({o}, {vals[0]})", INT
            if m == "compare" and len(vals) == 1:
                return f"crt.strcmp({o}, {vals[0]})", INT
        raise Unsupported(f"member function {m}() on {ot.cat}")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _walk(n: dict):
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(cur.get("children", []))


def _walk_no_loops(n: dict):
    """Nodes of a statement, not descending into nested loops/switches."""
    stack = [n]
    while stack:
        cur = stack.pop()
        yield cur
        if cur is not n and cur.get("kind") in ("While", "For", "DoWhile", "ForRange", "Switch"):
            continue
        stack.extend(cur.get("children", []))


def is_zero(n: dict) -> bool:
    return n.get("kind") == "Literal" and n.get("value") in ("0", "'\\0'")


def is_literal_node(n: dict) -> bool:
    return unwrap(n).get("kind") == "Literal"


def strip_parens(code: str) -> str:
    if code.startswith("(") and code.endswith(")"):
        depth = 0
        for i, c in enumerate(code):
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0 and i != len(code) - 1:
                    return code
        return code[1:-1]
    return code


def translate_project(files: list[FileIR], macros: dict, title: str) -> PyResult:
    return PyGen(files, macros).translate(title)
