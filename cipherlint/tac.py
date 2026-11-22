"""Three-address code (TAC) generation and optimisation.

Intermediate code generation (Dragon Book, ch. 6) for the C subset parsed by
the front-end, followed by classic machine-independent optimisations
(ch. 8-9) over basic blocks and a control-flow graph:

    constant folding + algebraic simplification     (local)
    global constant propagation                     (iterative data-flow)
    copy propagation                                (local)
    common-subexpression elimination                (local value numbering)
    branch folding                                  (constant conditions)
    unreachable-code elimination + jump cleanup     (CFG reachability)
    dead-code elimination                           (live-variable analysis)

Instruction forms (quadruples ``op, a, b, dst``)::

    x = y            x = y op z          x = op y          x = (T) y
    x = y[i]         y[i] = x            x = &y            x = *p      *p = x
    x = s.f          s.f = x
    param x          x = call f, n       call f, n         return [x]
    goto L           if x goto L         ifFalse x goto L  L:
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .ir import FileIR, FuncInfo, attr, base_name, call_args, callee, decode_c_string, has, kids, parse_int

# --------------------------------------------------------------------------
# instructions
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Const:
    value: object
    kind: str  # int | float | str

    def __str__(self) -> str:
        if self.kind == "str":
            return '"' + str(self.value).encode("unicode_escape").decode("ascii").replace('"', '\\"') + '"'
        if self.kind == "float":
            return repr(float(self.value))
        return str(self.value)


Operand = "str | Const"   # a name (variable / temporary) or a constant

BINOPS = {"+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "==", "!=", "<", ">", "<=", ">="}
UNOPS = {"neg", "not", "~"}
PURE = BINOPS | UNOPS | {"=", "cast", "[]", ".", "&"}
JUMPS = {"goto", "if", "ifFalse"}


@dataclass
class Instr:
    op: str
    a: object = None
    b: object = None
    dst: object = None
    line: int = 0
    note: str = ""

    def uses(self) -> list:
        """Names read by this instruction."""
        op = self.op
        vals = []
        if op in BINOPS or op in ("[]",):
            vals = [self.a, self.b]
        elif op in UNOPS or op in ("=", "cast", "&", "deref", "param", "if", "ifFalse", "return", "."):
            vals = [self.a]
        elif op == "[]=":
            vals = [self.a, self.b, self.dst]
        elif op == ".=":
            vals = [self.b, self.dst]
        elif op == "deref=":
            vals = [self.a, self.dst]
        return [v for v in vals if isinstance(v, str)]

    def defines(self):
        if self.op in PURE or self.op in ("deref",) or (self.op == "call" and self.dst is not None):
            return self.dst
        return None

    def replace_uses(self, mapping: dict) -> bool:
        changed = False

        def sub(v):
            nonlocal changed
            if isinstance(v, str) and v in mapping:
                changed = True
                return mapping[v]
            return v
        op = self.op
        if op in BINOPS or op == "[]":
            self.a, self.b = sub(self.a), sub(self.b)
        elif op in UNOPS or op in ("=", "cast", "deref", "param", "if", "ifFalse", "return", "."):
            self.a = sub(self.a)
        elif op == "[]=":
            self.a, self.b = sub(self.a), sub(self.b)
        elif op == ".=":
            self.b = sub(self.b)
        elif op == "deref=":
            self.a = sub(self.a)
        return changed

    def __str__(self) -> str:
        a, b, d, op = self.a, self.b, self.dst, self.op
        if op == "label":
            return f"{d}:"
        if op == "goto":
            return f"    goto {d}"
        if op in ("if", "ifFalse"):
            return f"    {op} {a} goto {d}"
        if op == "=":
            return f"    {d} = {a}"
        if op in BINOPS:
            return f"    {d} = {a} {op} {b}"
        if op == "neg":
            return f"    {d} = - {a}"
        if op == "not":
            return f"    {d} = ! {a}"
        if op == "~":
            return f"    {d} = ~ {a}"
        if op == "cast":
            return f"    {d} = ({b}) {a}"
        if op == "[]":
            return f"    {d} = {a}[{b}]"
        if op == "[]=":
            return f"    {d}[{a}] = {b}"
        if op == "&":
            return f"    {d} = &{a}"
        if op == "deref":
            return f"    {d} = *{a}"
        if op == "deref=":
            return f"    *{d} = {a}"
        if op == ".":
            return f"    {d} = {a}.{b}"
        if op == ".=":
            return f"    {d}.{a} = {b}"
        if op == "param":
            return f"    param {a}"
        if op == "call":
            return f"    {d} = call {a}, {b}" if d is not None else f"    call {a}, {b}"
        if op == "return":
            return "    return" if a is None else f"    return {a}"
        if op == "nop":
            return f"    ; {self.note}"
        return f"    {op} {a} {b} {d}"


@dataclass
class TacFunction:
    name: str
    params: list[str]
    code: list[Instr]
    file: str = ""
    line: int = 0
    address_taken: set = field(default_factory=set)
    unsupported: list[str] = field(default_factory=list)

    def render(self) -> str:
        out = [f"func {self.name}({', '.join(self.params)})   # {self.file}:{self.line}"]
        out += [str(i) for i in self.code]
        out.append("endfunc")
        return "\n".join(out)

    @property
    def size(self) -> int:
        return sum(1 for i in self.code if i.op not in ("label", "nop"))


# --------------------------------------------------------------------------
# generation
# --------------------------------------------------------------------------

SIZEOF = {"char": 1, "bool": 1, "_Bool": 1, "short": 2, "int": 4, "unsigned": 4, "float": 4,
          "long": 8, "double": 8, "size_t": 8, "int8_t": 1, "uint8_t": 1, "int16_t": 2,
          "uint16_t": 2, "int32_t": 4, "uint32_t": 4, "int64_t": 8, "uint64_t": 8}


def literal_const(n: dict) -> Const:
    lit = attr(n, "lit")
    v = n.get("value", "")
    if lit == "int":
        return Const(parse_int(v) or 0, "int")
    if lit == "float":
        return Const(float(v.rstrip("fFlL")), "float")
    if lit == "char":
        body = decode_c_string(v[v.find("'") + 1:-1])
        return Const(ord(body[0]) if body else 0, "int")
    if lit == "bool":
        return Const(1 if v == "true" else 0, "int")
    if lit == "null":
        return Const(0, "int")
    return Const(decode_c_string(v), "str")


class _Unsupported(Exception):
    pass


class TacGenerator:
    def __init__(self, fir: FileIR, macros: dict | None = None):
        self.f = fir
        self.macros = macros if macros is not None else fir.macros
        self.code: list[Instr] = []
        self.temps = 0
        self.labels = 0
        self.loops: list[tuple[str, str]] = []  # (break label, continue label)
        self.addr: set[str] = set()
        self.notes: list[str] = []
        self.line = 0

    # -- helpers
    def temp(self) -> str:
        self.temps += 1
        return f"t{self.temps}"

    def label(self) -> str:
        self.labels += 1
        return f"L{self.labels}"

    def emit(self, op, a=None, b=None, dst=None, note=""):
        self.code.append(Instr(op, a, b, dst, self.line, note))

    def place(self, lab: str) -> None:
        self.emit("label", dst=lab)

    def unsupported(self, what: str):
        self.notes.append(what)
        t = self.temp()
        self.emit("nop", note=f"unsupported: {what}")
        return t

    # -- functions
    def function(self, fn: FuncInfo) -> TacFunction:
        self.code, self.temps, self.labels, self.loops, self.addr, self.notes = [], 0, 0, [], set(), []
        self.line = fn.line
        if fn.body is not None:
            self.stmt(fn.body)
        if not self.code or self.code[-1].op != "return":
            self.emit("return")
        tf = TacFunction(fn.name, [p.get("name", "") for p in fn.params], self.code, fn.file.rel, fn.line,
                         set(self.addr), list(self.notes))
        return tf

    # -- expressions
    def expr(self, n: dict, want: bool = True):
        k = n.get("kind")
        self.line = n.get("line", self.line)
        ch = kids(n)
        if k == "Literal":
            return literal_const(n)
        if k == "Ident":
            name = n.get("name", "")
            m = self.macros.get(name)
            if m is not None and not m.get("function_like"):
                v = (m.get("value") or "").strip()
                iv = parse_int(v)
                if iv is not None:
                    return Const(iv, "int")
                if re.fullmatch(r"\d+\.\d*([eE][-+]?\d+)?[fF]?", v):
                    return Const(float(v.rstrip("fF")), "float")
            if name in ("NULL", "nullptr"):
                return Const(0, "int")
            return base_name(name) if name.startswith("std::") else name
        if k == "Binary":
            op = n.get("name")
            if op in ("&&", "||"):
                return self.bool_value(n)
            if op == ",":
                self.expr(ch[0], False)
                return self.expr(ch[1], want)
            a = self.expr(ch[0])
            b = self.expr(ch[1])
            t = self.temp()
            self.emit(op, a, b, t)
            return t
        if k == "Unary":
            op = n.get("name")
            if op in ("++", "--"):
                target = ch[0]
                old = None
                if has(n, "postfix") and want:
                    old = self.temp()
                    self.emit("=", self.expr(target), None, old)
                cur = self.expr(target)
                t = self.temp()
                self.emit("+" if op == "++" else "-", cur, Const(1, "int"), t)
                self.store(target, t)
                return old if old is not None else self.expr(target)
            if op == "!":
                return self.bool_value(n)
            if op == "&":
                inner = ch[0]
                if inner.get("kind") == "Ident":
                    self.addr.add(inner.get("name", ""))
                t = self.temp()
                self.emit("&", self.expr(inner), None, t)
                return t
            if op == "*":
                t = self.temp()
                self.emit("deref", self.expr(ch[0]), None, t)
                return t
            if op == "+":
                return self.expr(ch[0])
            a = self.expr(ch[0])
            if isinstance(a, Const) and op == "-" and a.kind in ("int", "float"):
                return Const(-a.value, a.kind)  # type: ignore[operator]
            t = self.temp()
            self.emit({"-": "neg", "~": "~"}.get(op, op), a, None, t)
            return t
        if k == "Assign":
            lhs, rhs = ch
            op = n.get("name")
            if op == "=":
                v = self.expr(rhs)
            else:
                cur = self.expr(lhs)
                r = self.expr(rhs)
                v = self.temp()
                self.emit(op[:-1], cur, r, v)
            return self.store(lhs, v)
        if k == "Ternary":
            c, a, b = ch
            t, lelse, lend = self.temp(), self.label(), self.label()
            self.cond(c, None, lelse)
            self.emit("=", self.expr(a), None, t)
            self.emit("goto", dst=lend)
            self.place(lelse)
            self.emit("=", self.expr(b), None, t)
            self.place(lend)
            return t
        if k == "Call":
            name = n.get("name") or "<indirect>"
            fn_node = ch[0] if ch else None
            args = call_args(n)
            vals = []
            if fn_node is not None and fn_node.get("kind") == "Member" and kids(fn_node):
                vals.append(self.expr(kids(fn_node)[0]))
            vals += [self.expr(a) for a in args]
            for v in vals:
                self.emit("param", v)
            if want:
                t = self.temp()
                self.emit("call", base_name(name), len(vals), t)
                return t
            self.emit("call", base_name(name), len(vals), None)
            return None
        if k == "Index":
            base = self.expr(ch[0])
            idx = self.expr(ch[1])
            t = self.temp()
            self.emit("[]", base, idx, t)
            return t
        if k == "Member":
            obj = self.expr(ch[0])
            t = self.temp()
            self.emit(".", obj, n.get("name", ""), t)
            return t
        if k == "Cast":
            v = self.expr(ch[-1]) if ch else Const(0, "int")
            ty = n.get("type", "").strip()
            t = self.temp()
            self.emit("cast", v, ty, t)
            return t
        if k == "Sizeof":
            if n.get("type"):
                words = n["type"].replace("const", "").split()
                if "*" in n["type"]:
                    return Const(8, "int")
                if words and words[-1] in SIZEOF:
                    return Const(SIZEOF[words[-1]], "int")
                return f"sizeof({n['type']})"
            inner = ch[0] if ch else None
            if inner is not None and inner.get("kind") == "Ident":
                sym = self.f.find_symbol(inner.get("name", ""), None)
                return f"sizeof({inner.get('name')})" if sym is None else f"sizeof({inner.get('name')})"
            return "sizeof(expr)"
        return self.unsupported(k or "?")

    def store(self, lhs: dict, v):
        k = lhs.get("kind")
        if k == "Ident":
            name = lhs.get("name", "")
            last = self.code[-1] if self.code else None
            # x = t1 directly when t1 was just computed: rewrite its destination
            if last is not None and last.dst == v and isinstance(v, str) and re.fullmatch(r"t\d+", v) \
                    and last.op in PURE and not any(v in i.uses() for i in self.code):
                last.dst = name
            else:
                self.emit("=", v, None, name)
            return name
        if k == "Index":
            base = self.expr(kids(lhs)[0])
            idx = self.expr(kids(lhs)[1])
            self.emit("[]=", idx, v, base)
            return v
        if k == "Member":
            obj = self.expr(kids(lhs)[0])
            self.emit(".=", lhs.get("name", ""), v, obj)
            return v
        if k == "Unary" and lhs.get("name") == "*":
            p = self.expr(kids(lhs)[0])
            self.emit("deref=", v, None, p)
            return v
        return self.unsupported(f"assignment to {k}")

    def bool_value(self, n: dict) -> str:
        t, lf, lend = self.temp(), self.label(), self.label()
        self.cond(n, None, lf)
        self.emit("=", Const(1, "int"), None, t)
        self.emit("goto", dst=lend)
        self.place(lf)
        self.emit("=", Const(0, "int"), None, t)
        self.place(lend)
        return t

    def cond(self, n: dict, lt: str | None, lf: str | None) -> None:
        """Jumping code: go to lt if n is true, lf if false (None = fall through)."""
        k, op, ch = n.get("kind"), n.get("name"), kids(n)
        if k == "Binary" and op == "&&":
            if lf is None:
                skip = self.label()
                self.cond(ch[0], None, skip)
                self.cond(ch[1], lt, None)
                self.place(skip)
            else:
                self.cond(ch[0], None, lf)
                self.cond(ch[1], lt, lf)
            return
        if k == "Binary" and op == "||":
            if lt is None:
                skip = self.label()
                self.cond(ch[0], skip, None)
                self.cond(ch[1], None, lf)
                self.place(skip)
            else:
                self.cond(ch[0], lt, None)
                self.cond(ch[1], lt, lf)
            return
        if k == "Unary" and op == "!":
            self.cond(ch[0], lf, lt)
            return
        v = self.expr(n)
        if lt and lf:
            self.emit("if", v, None, lt)
            self.emit("goto", dst=lf)
        elif lt:
            self.emit("if", v, None, lt)
        elif lf:
            self.emit("ifFalse", v, None, lf)

    # -- statements
    def stmt(self, n: dict) -> None:
        k = n.get("kind")
        self.line = n.get("line", self.line)
        ch = kids(n)
        if k in ("Block", "DeclStmt", "Try"):
            for c in ch:
                self.stmt(c)
        elif k == "MacroStmt":
            if len(ch) == 2:
                self.stmt(ch[1])
        elif k == "VarDecl":
            name = n.get("name", "")
            if not ch:
                return
            init = ch[0]
            if init.get("kind") == "InitList":
                self.init_list(name, init, [])
            elif attr(n, "init") == "ctor":
                for a in ch:
                    self.emit("param", self.expr(a))
                self.emit("call", base_name(n.get("type", "ctor")), len(ch), name)
            else:
                self.store({"kind": "Ident", "name": name}, self.expr(init))
        elif k == "ExprStmt":
            if ch:
                self.expr(ch[0], want=False)
        elif k == "If":
            lelse, lend = self.label(), self.label()
            self.cond(ch[0], None, lelse if len(ch) > 2 else lend)
            self.stmt(ch[1])
            if len(ch) > 2:
                self.emit("goto", dst=lend)
                self.place(lelse)
                self.stmt(ch[2])
            self.place(lend)
        elif k == "While":
            lbegin, lend = self.label(), self.label()
            self.place(lbegin)
            self.cond(ch[0], None, lend)
            self.loops.append((lend, lbegin))
            self.stmt(ch[1])
            self.loops.pop()
            self.emit("goto", dst=lbegin)
            self.place(lend)
        elif k == "DoWhile":
            lbegin, lcond, lend = self.label(), self.label(), self.label()
            self.place(lbegin)
            self.loops.append((lend, lcond))
            self.stmt(ch[0])
            self.loops.pop()
            self.place(lcond)
            self.cond(ch[1], lbegin, None)
            self.place(lend)
        elif k == "For":
            init, c, step, body = ch
            self.stmt(init)
            lcond, lstep, lend = self.label(), self.label(), self.label()
            self.place(lcond)
            if c.get("kind") != "Empty":
                self.cond(c, None, lend)
            self.loops.append((lend, lstep))
            self.stmt(body)
            self.loops.pop()
            self.place(lstep)
            if step.get("kind") != "Empty":
                self.expr(step, want=False)
            self.emit("goto", dst=lcond)
            self.place(lend)
        elif k == "Switch":
            v = self.expr(ch[0])
            body = ch[1]
            items = kids(body) if body.get("kind") == "Block" else [body]
            lend = self.label()
            case_labels = []
            default_label = None
            for it in items:
                if it.get("kind") == "Case":
                    lab = self.label()
                    case_labels.append((it, lab))
                    t = self.temp()
                    self.emit("==", v, self.expr(kids(it)[0]), t)
                    self.emit("if", t, None, lab)
                elif it.get("kind") == "Default":
                    default_label = self.label()
            self.emit("goto", dst=default_label or lend)
            labels = dict((id(c), lab) for c, lab in case_labels)
            outer_continue = self.loops[-1][1] if self.loops else lend
            self.loops.append((lend, outer_continue))
            for it in items:
                if it.get("kind") == "Case":
                    self.place(labels[id(it)])
                elif it.get("kind") == "Default":
                    self.place(default_label)  # type: ignore[arg-type]
                else:
                    self.stmt(it)
            self.loops.pop()
            self.place(lend)
        elif k == "Break":
            if self.loops:
                self.emit("goto", dst=self.loops[-1][0])
        elif k == "Continue":
            if self.loops:
                self.emit("goto", dst=self.loops[-1][1])
        elif k == "Return":
            self.emit("return", self.expr(ch[0]) if ch else None)
        elif k == "Label":
            self.place(f"U_{n.get('name')}")
        elif k == "Goto":
            self.emit("goto", dst=f"U_{n.get('name')}")
        elif k in ("Empty", "Case", "Default", "Error", "Using", "Asm", "Include", "Macro", "Directive",
                   "Record", "Enum", "Typedef", "Function"):
            pass
        else:
            self.unsupported(k or "?")

    def init_list(self, name: str, lst: dict, prefix: list) -> None:
        for i, e in enumerate(kids(lst)):
            if e.get("kind") == "InitList":
                t = self.temp()
                self.emit("[]", name if not prefix else prefix[-1], Const(i, "int"), t)
                self.init_list(name, e, prefix + [t])
            elif e.get("kind") == "Designator":
                self.emit(".=", e.get("name", ""), self.expr(kids(e)[0]), name)
            else:
                self.emit("[]=", Const(i, "int"), self.expr(e), prefix[-1] if prefix else name)


# --------------------------------------------------------------------------
# control-flow graph and optimisation
# --------------------------------------------------------------------------

def basic_blocks(code: list[Instr]) -> list[list[int]]:
    """Partition instruction indexes into basic blocks (leaders algorithm)."""
    if not code:
        return []
    leaders = {0}
    for i, ins in enumerate(code):
        if ins.op == "label":
            leaders.add(i)
        if ins.op in JUMPS or ins.op == "return":
            leaders.add(i + 1)
    starts = sorted(x for x in leaders if x < len(code))
    return [list(range(s, e)) for s, e in zip(starts, starts[1:] + [len(code)])]


def cfg(code: list[Instr]):
    blocks = basic_blocks(code)
    label_block = {}
    for bi, b in enumerate(blocks):
        for i in b:
            if code[i].op == "label":
                label_block[code[i].dst] = bi
    succ: list[set[int]] = [set() for _ in blocks]
    for bi, b in enumerate(blocks):
        last = code[b[-1]]
        if last.op == "goto":
            if last.dst in label_block:
                succ[bi].add(label_block[last.dst])
        elif last.op in ("if", "ifFalse"):
            if last.dst in label_block:
                succ[bi].add(label_block[last.dst])
            if bi + 1 < len(blocks):
                succ[bi].add(bi + 1)
        elif last.op != "return" and bi + 1 < len(blocks):
            succ[bi].add(bi + 1)
    pred: list[set[int]] = [set() for _ in blocks]
    for bi, ss in enumerate(succ):
        for s in ss:
            pred[s].add(bi)
    return blocks, succ, pred


def c_binop(op: str, a: Const, b: Const) -> Const | None:
    x, y = a.value, b.value
    if a.kind == "str" or b.kind == "str":
        return None
    is_float = a.kind == "float" or b.kind == "float"
    try:
        if op == "+":
            r = x + y
        elif op == "-":
            r = x - y
        elif op == "*":
            r = x * y
        elif op == "/":
            if y == 0:
                return None
            r = x / y if is_float else int(x / y) if abs(x) < 2 ** 52 else None
        elif op == "%":
            if is_float or y == 0:
                return None
            r = x - y * int(x / y)
        elif op in ("<<", ">>", "&", "|", "^"):
            if is_float:
                return None
            r = {"<<": x << y if 0 <= y < 64 else None, ">>": x >> y if 0 <= y < 64 else None,
                 "&": x & y, "|": x | y, "^": x ^ y}[op]
        else:
            r = int({"==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op])
            return Const(r, "int")
    except (TypeError, OverflowError):
        return None
    if r is None:
        return None
    if is_float:
        return Const(float(r), "float")
    if not -(2 ** 63) <= r < 2 ** 63:
        return None
    return Const(int(r), "int")


def is_temp(v) -> bool:
    return isinstance(v, str) and re.fullmatch(r"t\d+", v) is not None


class Optimizer:
    def __init__(self, fn: TacFunction, globals_: set[str] | None = None):
        self.fn = fn
        self.globals = globals_ or set()
        self.stats: dict[str, int] = {}

    def count(self, name: str, n: int = 1) -> None:
        if n:
            self.stats[name] = self.stats.get(name, 0) + n

    @property
    def unsafe(self) -> set[str]:
        """Names whose value may change behind our back (aliasing)."""
        return self.fn.address_taken | self.globals

    def run(self, max_rounds: int = 25) -> dict[str, int]:
        for _ in range(max_rounds):
            before = [str(i) for i in self.fn.code]
            self.fold()
            self.const_propagation()
            self.fold()
            self.copy_propagation()
            self.cse()
            self.branch_folding()
            self.unreachable()
            self.dead_code()
            if [str(i) for i in self.fn.code] == before:
                break
        return self.stats

    # constant folding and algebraic identities (per instruction)
    def fold(self) -> None:
        n = 0
        for ins in self.fn.code:
            op, a, b = ins.op, ins.a, ins.b
            if op in BINOPS and isinstance(a, Const) and isinstance(b, Const):
                r = c_binop(op, a, b)
                if r is not None:
                    ins.op, ins.a, ins.b = "=", r, None
                    n += 1
            elif op == "neg" and isinstance(a, Const) and a.kind != "str":
                ins.op, ins.a = "=", Const(-a.value, a.kind)  # type: ignore[operator]
                n += 1
            elif op == "not" and isinstance(a, Const) and a.kind != "str":
                ins.op, ins.a = "=", Const(int(not a.value), "int")
                n += 1
            elif op in ("+", "-", "*", "/", "|", "<<", ">>") and isinstance(b, Const) and b.kind == "int":
                if (b.value == 0 and op in ("+", "-", "|", "<<", ">>")) or (b.value == 1 and op in ("*", "/")):
                    ins.op, ins.b = "=", None
                    self.count("algebraic simplification")
                elif b.value == 0 and op == "*" and isinstance(a, str):
                    ins.op, ins.a, ins.b = "=", Const(0, "int"), None
                    self.count("algebraic simplification")
            elif op in ("+", "*") and isinstance(a, Const) and a.kind == "int" and isinstance(b, str):
                if (a.value == 0 and op == "+") or (a.value == 1 and op == "*"):
                    ins.op, ins.a, ins.b = "=", b, None
                    self.count("algebraic simplification")
            elif op == "cast" and isinstance(a, Const) and a.kind in ("int", "float"):
                ty = str(b)
                if "*" not in ty and any(w in ty for w in ("int", "long", "short", "char", "size_t", "unsigned")):
                    ins.op, ins.a, ins.b = "=", Const(int(a.value), "int"), None
                    n += 1
                elif "*" not in ty and ("double" in ty or "float" in ty):
                    ins.op, ins.a, ins.b = "=", Const(float(a.value), "float"), None
                    n += 1
        self.count("constant folding", n)

    # global constant propagation: iterative data-flow over the CFG
    def const_propagation(self) -> None:
        code = self.fn.code
        blocks, succ, pred = cfg(code)
        if not blocks:
            return
        NAC = object()
        unsafe = self.unsafe
        params = set(self.fn.params)

        def transfer(state: dict, bi: int, apply: bool) -> tuple[dict, int]:
            st = dict(state)
            replaced = 0
            for i in blocks[bi]:
                ins = code[i]
                if apply:
                    mapping = {v: st[v] for v in ins.uses() if isinstance(st.get(v), Const)
                               and v not in unsafe}
                    if mapping and ins.op not in ("[]=",) and ins.replace_uses(mapping):
                        replaced += 1
                    elif mapping and ins.op == "[]=":
                        # only the index/value operands, never the array base
                        m2 = {k: v for k, v in mapping.items() if k != ins.dst}
                        if m2 and ins.replace_uses(m2):
                            replaced += 1
                d = ins.defines()
                if d is not None:
                    if ins.op == "=" and isinstance(ins.a, Const):
                        st[d] = ins.a
                    elif ins.op == "=" and isinstance(ins.a, str) and isinstance(st.get(ins.a), Const) \
                            and ins.a not in unsafe:
                        st[d] = st[ins.a]
                    else:
                        st[d] = NAC
                if ins.op == "call":
                    for g in self.globals:
                        st[g] = NAC
            return st, replaced

        def meet(states: list[dict]) -> dict:
            if not states:
                return {}
            keys = set().union(*states)
            out = {}
            for k in keys:
                vals = [s.get(k, NAC if k in params or k in unsafe else None) for s in states]
                defined = [v for v in vals if v is not None]
                if not defined:
                    continue
                if any(v is NAC for v in defined) or len(set(map(str, defined))) > 1 or \
                        len(defined) < len(vals):
                    out[k] = NAC
                else:
                    out[k] = defined[0]
            return out

        IN: list[dict] = [dict() for _ in blocks]
        OUT: list[dict | None] = [None for _ in blocks]
        changed = True
        rounds = 0
        while changed and rounds < 50:
            changed = False
            rounds += 1
            for bi in range(len(blocks)):
                preds = [OUT[p] for p in pred[bi] if OUT[p] is not None]
                new_in = {} if bi == 0 else meet(preds)  # type: ignore[arg-type]
                if bi != 0 and len(preds) < len(pred[bi]):
                    # unvisited predecessors (back edges) are treated optimistically
                    pass
                IN[bi] = new_in
                out, _ = transfer(new_in, bi, apply=False)
                if out != OUT[bi]:
                    OUT[bi] = out
                    changed = True
        total = 0
        for bi in range(len(blocks)):
            _, r = transfer(IN[bi], bi, apply=True)
            total += r
        self.count("constant propagation", total)

    # local copy propagation: after x = y, use y for x until either changes
    def copy_propagation(self) -> None:
        code = self.fn.code
        n = 0
        unsafe = self.unsafe
        for b in basic_blocks(code):
            copies: dict[str, object] = {}
            for i in b:
                ins = code[i]
                if copies:
                    m = {k: v for k, v in copies.items() if k in ins.uses()}
                    if ins.op == "[]=":
                        m.pop(ins.dst, None)
                    if m and ins.replace_uses(m):
                        n += 1
                d = ins.defines()
                if d is not None:
                    copies = {k: v for k, v in copies.items() if k != d and v != d}
                    if ins.op == "=" and isinstance(ins.a, str) and d not in unsafe and ins.a not in unsafe \
                            and d != ins.a:
                        copies[d] = ins.a
                if ins.op in ("call", "deref=", "[]=", ".="):
                    copies = {k: v for k, v in copies.items() if k not in unsafe and v not in unsafe}
                    if ins.op == "call":
                        copies = {k: v for k, v in copies.items() if k not in self.globals and v not in self.globals}
        self.count("copy propagation", n)

    # local common-subexpression elimination (value numbering on expressions)
    def cse(self) -> None:
        code = self.fn.code
        n = 0
        for b in basic_blocks(code):
            avail: dict[tuple, str] = {}
            for i in b:
                ins = code[i]
                key = None
                if ins.op in BINOPS or ins.op in UNOPS:
                    a, bb = str(ins.a), str(ins.b)
                    if ins.op in ("+", "*", "==", "!=", "&", "|", "^") and a > bb:
                        a, bb = bb, a
                    key = (ins.op, a, bb)
                    if key in avail and avail[key] != ins.dst:
                        ins.op, ins.a, ins.b = "=", avail[key], None
                        n += 1
                        key = None
                d = ins.defines()
                if d is not None:
                    avail = {k: v for k, v in avail.items() if v != d and d not in (k[1], k[2])}
                    if key is not None and d not in (str(ins.a), str(ins.b)):
                        avail[key] = d
                if ins.op in ("call", "deref=", "[]=", ".="):
                    avail = {k: v for k, v in avail.items()
                             if not (set(k[1:]) & (self.unsafe | {str(ins.dst)}))}
        self.count("common-subexpression elimination", n)

    def branch_folding(self) -> None:
        n = 0
        new = []
        for ins in self.fn.code:
            if ins.op in ("if", "ifFalse") and isinstance(ins.a, Const):
                truth = bool(ins.a.value)
                if (ins.op == "if") == truth:
                    new.append(Instr("goto", dst=ins.dst, line=ins.line))
                n += 1
                continue
            new.append(ins)
        self.fn.code = new
        self.count("branch folding", n)

    def unreachable(self) -> None:
        code = self.fn.code
        blocks, succ, _ = cfg(code)
        if not blocks:
            return
        seen, stack = {0}, [0]
        while stack:
            for s in succ[stack.pop()]:
                if s not in seen:
                    seen.add(s)
                    stack.append(s)
        removed = sum(1 for bi, b in enumerate(blocks) if bi not in seen
                      for i in b if code[i].op not in ("label", "nop"))
        keep = [code[i] for bi, b in enumerate(blocks) if bi in seen for i in b]
        # goto L immediately followed by L:
        cleaned = []
        skip_next = False
        for j, ins in enumerate(keep):
            if skip_next:
                skip_next = False
                continue
            if ins.op == "goto" and j + 1 < len(keep) and keep[j + 1].op == "label" and keep[j + 1].dst == ins.dst:
                removed += 1
                continue
            # peephole: "ifFalse x goto A; goto B; A:"  ->  "if x goto B; A:"
            if ins.op in ("if", "ifFalse") and j + 2 < len(keep) and keep[j + 1].op == "goto" \
                    and keep[j + 2].op == "label" and keep[j + 2].dst == ins.dst:
                cleaned.append(Instr("ifFalse" if ins.op == "if" else "if", ins.a, None, keep[j + 1].dst,
                                     ins.line))
                skip_next = True
                self.count("jump inversion")
                continue
            cleaned.append(ins)
        targets = {i.dst for i in cleaned if i.op in JUMPS}
        cleaned = [i for i in cleaned if i.op != "label" or i.dst in targets or str(i.dst).startswith("U_")]
        self.fn.code = cleaned
        self.count("unreachable-code elimination", removed)

    # dead-code elimination with live-variable analysis
    def dead_code(self) -> None:
        code = self.fn.code
        blocks, succ, _ = cfg(code)
        if not blocks:
            return
        always = self.unsafe
        use_b, def_b = [], []
        for b in blocks:
            u, d = set(), set()
            for i in b:
                ins = code[i]
                for v in ins.uses():
                    if v not in d:
                        u.add(v)
                x = ins.defines()
                if x is not None:
                    d.add(x)
            use_b.append(u)
            def_b.append(d)
        live_in = [set() for _ in blocks]
        live_out = [set() for _ in blocks]
        changed = True
        while changed:
            changed = False
            for bi in reversed(range(len(blocks))):
                out = set().union(*(live_in[s] for s in succ[bi])) if succ[bi] else set()
                inn = use_b[bi] | (out - def_b[bi])
                if out != live_out[bi] or inn != live_in[bi]:
                    live_out[bi], live_in[bi] = out, inn
                    changed = True
        dead = set()
        for bi, b in enumerate(blocks):
            live = set(live_out[bi])
            for i in reversed(b):
                ins = code[i]
                d = ins.defines()
                if d is not None and ins.op in PURE and d not in live and d not in always \
                        and ins.op != "&":
                    dead.add(i)
                    continue
                if d is not None:
                    live.discard(d)
                live |= set(ins.uses())
        self.fn.code = [ins for i, ins in enumerate(code) if i not in dead]
        self.count("dead-code elimination", len(dead))


# --------------------------------------------------------------------------
# project-level driver
# --------------------------------------------------------------------------

@dataclass
class TacProgram:
    functions: list[TacFunction]
    original_size: int
    optimized_size: int
    stats: dict[str, int]
    raw: dict[str, str]

    def render(self, optimized: bool = True) -> str:
        if optimized:
            return "\n\n".join(f.render() for f in self.functions)
        return "\n\n".join(self.raw.values())


def generate_program(files: list[FileIR], macros: dict | None = None, optimize: bool = True) -> TacProgram:
    funcs: list[TacFunction] = []
    raw: dict[str, str] = {}
    globals_: set[str] = set()
    for f in files:
        for s in f.symbols:
            if s.get("scope") == "global" and s.get("kind") == "variable":
                globals_.add(s.get("name", ""))
    for f in files:
        gen = TacGenerator(f, macros if macros is not None else f.macros)
        for fn in f.funcs:
            tf = gen.function(fn)
            raw[f"{f.rel}:{fn.name}:{fn.line}"] = tf.render()
            funcs.append(tf)
    original = sum(t.size for t in funcs)
    stats: dict[str, int] = {}
    if optimize:
        for t in funcs:
            for k, v in Optimizer(t, globals_ | {n for n in globals_}).run().items():
                stats[k] = stats.get(k, 0) + v
    return TacProgram(funcs, original, sum(t.size for t in funcs), stats, raw)


# --------------------------------------------------------------------------
# reference interpreter (used by the tests to prove that optimisation
# preserves behaviour)
# --------------------------------------------------------------------------

class _Return(Exception):
    def __init__(self, value):
        self.value = value


def interpret(program: dict[str, TacFunction], name: str, args: list, builtins: dict | None = None,
              step_limit: int = 2_000_000):
    builtins = builtins or {}
    steps = [0]

    def val(env, v):
        if isinstance(v, Const):
            return v.value
        if v in env:
            return env[v]
        return 0

    def run(fname, actuals):
        if fname in builtins:
            return builtins[fname](*actuals)
        fn = program[fname]
        env = dict(zip(fn.params, actuals))
        labels = {ins.dst: i for i, ins in enumerate(fn.code) if ins.op == "label"}
        pending: list = []
        pc = 0
        code = fn.code
        while pc < len(code):
            steps[0] += 1
            if steps[0] > step_limit:
                raise RuntimeError("step limit exceeded")
            ins = code[pc]
            op = ins.op
            pc += 1
            if op in BINOPS:
                x, y = val(env, ins.a), val(env, ins.b)
                if op == "/" and isinstance(x, int) and isinstance(y, int):
                    r = int(x / y)
                elif op == "%" and isinstance(x, int) and isinstance(y, int):
                    r = x - y * int(x / y)
                else:
                    r = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "/": lambda: x / y,
                         "%": lambda: x % y, "<<": lambda: x << y, ">>": lambda: x >> y,
                         "&": lambda: x & y, "|": lambda: x | y, "^": lambda: x ^ y,
                         "==": lambda: int(x == y), "!=": lambda: int(x != y), "<": lambda: int(x < y),
                         ">": lambda: int(x > y), "<=": lambda: int(x <= y), ">=": lambda: int(x >= y)}[op]()
                env[ins.dst] = r
            elif op == "=":
                env[ins.dst] = val(env, ins.a)
            elif op == "neg":
                env[ins.dst] = -val(env, ins.a)
            elif op == "not":
                env[ins.dst] = int(not val(env, ins.a))
            elif op == "~":
                env[ins.dst] = ~val(env, ins.a)
            elif op == "cast":
                x = val(env, ins.a)
                ty = str(ins.b)
                env[ins.dst] = float(x) if ("double" in ty or "float" in ty) else int(x)
            elif op == "[]":
                env[ins.dst] = val(env, ins.a)[val(env, ins.b)]
            elif op == "[]=":
                if ins.dst not in env:
                    env[ins.dst] = {}
                env[ins.dst][val(env, ins.a)] = val(env, ins.b)
            elif op == "label" or op == "nop":
                pass
            elif op == "goto":
                pc = labels[ins.dst]
            elif op == "if":
                if val(env, ins.a):
                    pc = labels[ins.dst]
            elif op == "ifFalse":
                if not val(env, ins.a):
                    pc = labels[ins.dst]
            elif op == "param":
                pending.append(val(env, ins.a))
            elif op == "call":
                n = int(ins.b)
                actual = pending[len(pending) - n:] if n else []
                del pending[len(pending) - n:]
                r = run(ins.a, actual)
                if ins.dst is not None:
                    env[ins.dst] = r
            elif op == "return":
                return None if ins.a is None else val(env, ins.a)
            else:
                raise RuntimeError(f"interpreter: unsupported instruction {op}")
        return None

    return run(name, list(args))
