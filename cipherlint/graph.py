"""Project-wide symbol and security dependency graph.

Built from the per-file JSON IR. It provides the three lookup maps described in
the proposal (section 5.4):

* ``file_includes`` -- which file includes which project headers,
* ``func_sinks``    -- which functions wrap (directly or transitively) a
                       dangerous sink with a parameter-derived argument,
* ``call_graph``    -- caller -> callee edges across files,

plus helpers for allocator wrappers / parameter-freeing functions used by the
cross-scope resource-mismatch analysis.
"""

from __future__ import annotations

import posixpath
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .ir import (MALLOC_FAMILY, FileIR, FuncInfo, NodeCtx, attr, base_name, call_args, callee,
                 has, idents_in, kids, unwrap, walk_no_lambda)

RELEASE_FUNCS = {"free", "cfree", "_aligned_free", "g_free", "kfree", "LocalFree", "GlobalFree"}
NO_MAIN_ENTRY = {"main", "wmain", "WinMain", "wWinMain", "_tmain", "DllMain"}


@dataclass
class WrapInfo:
    sink: str
    params: set[int]
    chain: list[tuple[str, int, str]]   # (file, line, description)


@dataclass
class AllocInfo:
    kind: str          # "malloc" | "new" | "new[]"
    chain: list[tuple[str, int, str]] = field(default_factory=list)


class ProjectGraph:
    def __init__(self, files: dict[str, FileIR]):
        self.files = files
        self.file_includes: dict[str, set[str]] = defaultdict(set)
        self.included_by: dict[str, set[str]] = defaultdict(set)
        self.external_includes: dict[str, set[str]] = defaultdict(set)
        self.missing_includes: dict[str, set[str]] = defaultdict(set)
        self.header_source: dict[str, str] = {}
        self.defs: dict[str, list[FuncInfo]] = defaultdict(list)
        self.declared: dict[str, set[str]] = defaultdict(set)    # file -> function names declared
        self.macros: dict[str, dict] = {}
        self.globals: dict[str, list[tuple[str, dict]]] = defaultdict(list)
        self.call_graph: dict[FuncInfo, set[FuncInfo]] = defaultdict(set)
        self.call_edges: list[tuple[NodeCtx, FuncInfo]] = []
        self.name_refs: Counter = Counter()
        self.known_names: set[str] = set()
        self.record_members: dict[str, set[str]] = defaultdict(set)
        self._resolve_cache: dict[int, tuple[list[FuncInfo], str]] = {}
        self._wrap_cache: dict[frozenset, dict[FuncInfo, dict[str, WrapInfo]]] = {}
        self._allocators: dict[FuncInfo, AllocInfo] | None = None
        self._frees: dict[FuncInfo, set[int]] | None = None
        self._build()

    # ----------------------------------------------------------------- build
    def _build(self) -> None:
        by_base: dict[str, list[str]] = defaultdict(list)
        for rel in self.files:
            by_base[posixpath.basename(rel)].append(rel)
        for rel, f in self.files.items():
            for inc in f.includes:
                target = self._resolve_include(rel, inc.get("path", ""), by_base)
                if target:
                    self.file_includes[rel].add(target)
                    self.included_by[target].add(rel)
                elif inc.get("system"):
                    self.external_includes[rel].add(inc.get("path", ""))
                else:
                    self.missing_includes[rel].add(inc.get("path", ""))
            for name, m in f.macros.items():
                self.macros.setdefault(name, dict(m, file=rel))
                self.known_names.add(name)
            for fn in f.funcs:
                self.defs[fn.base].append(fn)
            for summ in f.function_summaries:
                self.declared[rel].add(base_name(summ.get("name", "")))
            for s in f.symbols:
                name = s.get("name", "")
                if s.get("scope") in ("global", "member") or s.get("kind") in (
                        "function", "enumerator", "macro", "typedef", "struct", "class", "union",
                        "enum", "namespace", "method", "field"):
                    self.known_names.add(name)
                    self.known_names.add(base_name(name))
                if s.get("kind") == "variable" and s.get("scope") == "global":
                    self.globals[name].append((rel, s))
                # usage counting for unused-symbol checks
                if s.get("kind") in ("function", "variable", "method"):
                    self.name_refs[base_name(name)] += int(s.get("uses", 0))
            for u in f.unresolved:
                self.name_refs[base_name(u.get("name", ""))] += 1
            for r in f.records:
                for m in r.get("members", []):
                    self.record_members[base_name(r.get("name", ""))].add(base_name(m))
        # header <-> source by base name
        for rel in self.files:
            stem, ext = posixpath.splitext(rel)
            if ext in (".h", ".hpp"):
                for src_ext in (".cpp", ".cc", ".cxx"):
                    for cand in by_base.get(posixpath.basename(stem) + src_ext, []):
                        self.header_source[rel] = cand
        # call graph
        for f in self.files.values():
            for c in f.calls:
                if c.pseudo or c.func is None:
                    continue
                targets, _status = self.resolve_call(c)
                for t in targets:
                    self.call_graph[c.func].add(t)
                    self.call_edges.append((c, t))

    def _resolve_include(self, rel: str, path: str, by_base: dict[str, list[str]]) -> str | None:
        if not path:
            return None
        path = path.replace("\\", "/")
        cand = posixpath.normpath(posixpath.join(posixpath.dirname(rel), path))
        if cand in self.files:
            return cand
        if path in self.files:
            return path
        matches = [r for r in by_base.get(posixpath.basename(path), []) if r.endswith(path)]
        if len(matches) >= 1:
            return sorted(matches, key=len)[0]
        return None

    # --------------------------------------------------------------- queries
    def includes_closure(self, rel: str) -> set[str]:
        seen: set[str] = set()
        stack = [rel]
        while stack:
            cur = stack.pop()
            for nxt in self.file_includes.get(cur, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        return seen

    def includers_closure(self, rel: str) -> set[str]:
        seen: set[str] = set()
        stack = [rel]
        while stack:
            cur = stack.pop()
            for nxt in self.included_by.get(cur, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        return seen

    def visible_declarations(self, rel: str) -> set[str]:
        names = set(self.declared.get(rel, set()))
        for inc in self.includes_closure(rel):
            names |= self.declared.get(inc, set())
        return names

    @property
    def has_main(self) -> bool:
        return any(name in self.defs for name in NO_MAIN_ENTRY)

    def resolve_call(self, c: NodeCtx) -> tuple[list[FuncInfo], str]:
        """Link a call site to project definitions: (targets, status).

        status is "internal" (one target), "ambiguous" (several) or "external".
        """
        key = id(c.node)
        if key in self._resolve_cache:
            return self._resolve_cache[key]
        callee_node = kids(c.node)[0] if kids(c.node) else None
        res: tuple[list[FuncInfo], str]
        if callee_node is None or callee_node.get("kind") != "Ident":
            res = ([], "external")
        else:
            name = c.callee
            argc = len(c.args)
            cands = [d for d in self.defs.get(name, []) if not d.is_method or "::" in c.node.get("name", "")]
            same = [d for d in cands if d.file is c.file]
            visible = same or [d for d in cands if not d.is_static]
            fitting = [d for d in visible if d.accepts(argc)]
            if not fitting:
                res = ([], "external")
            elif len(fitting) == 1:
                res = (fitting, "internal")
            else:
                res = (fitting, "ambiguous")
        self._resolve_cache[key] = res
        return res

    # ---------------------------------------------------- sinks / wrappers
    @staticmethod
    def param_flow(fn: FuncInfo) -> dict[str, set[int]]:
        """Map local names to the parameter indexes their value derives from."""
        flow: dict[str, set[int]] = {p: {i} for i, p in enumerate(fn.param_names) if p}
        if fn.body is None:
            return flow
        nodes = [n for n in walk_no_lambda(fn.body) if n.get("kind") in ("VarDecl", "Assign")]
        for _ in range(2):
            for n in nodes:
                if n.get("kind") == "VarDecl":
                    target, src = n.get("name", ""), kids(n)
                else:
                    lhs = kids(n)[0] if kids(n) else None
                    if not lhs or lhs.get("kind") != "Ident":
                        continue
                    target, src = base_name(lhs.get("name", "")), kids(n)[1:]
                srcs: set[int] = set()
                for s in src:
                    for name in idents_in(s):
                        srcs |= flow.get(name, set())
                # snprintf(buf, n, "%s", param) style: buffer filled from a parameter
                if srcs and target:
                    flow.setdefault(target, set()).update(srcs)
            for c in fn.file.calls:
                if c.func is not fn or c.callee not in ("snprintf", "sprintf", "strcpy", "strncpy",
                                                        "strcat", "strncat", "memcpy"):
                    continue
                if not c.args or unwrap(c.args[0]).get("kind") != "Ident":
                    continue
                dst = base_name(unwrap(c.args[0]).get("name", ""))
                srcs = set()
                for a in c.args[1:]:
                    for name in idents_in(a):
                        srcs |= flow.get(name, set())
                if srcs:
                    flow.setdefault(dst, set()).update(srcs)
        return flow

    def wrappers(self, sinks: frozenset[str]) -> dict[FuncInfo, dict[str, WrapInfo]]:
        if sinks in self._wrap_cache:
            return self._wrap_cache[sinks]
        wraps: dict[FuncInfo, dict[str, WrapInfo]] = defaultdict(dict)
        flows: dict[FuncInfo, dict[str, set[int]]] = {}
        all_funcs = [fn for f in self.files.values() for fn in f.funcs]
        for fn in all_funcs:
            flows[fn] = self.param_flow(fn)
        # direct sink calls
        for fn in all_funcs:
            flow = flows[fn]
            for c in fn.file.calls:
                if c.func is not fn or c.callee not in sinks:
                    continue
                params: set[int] = set()
                for a in c.args:
                    for name in idents_in(a):
                        params |= flow.get(name, set())
                if params:
                    wraps[fn][c.callee] = WrapInfo(
                        c.callee, params,
                        [(fn.file.rel, c.line, f"{fn.base}() passes its parameter to {c.callee}()")])
        # transitive closure through project calls
        for _ in range(8):
            changed = False
            for c, target in self.call_edges:
                fn = c.func
                if fn is None or target not in wraps or target is fn:
                    continue
                flow = flows.get(fn, {})
                for sink, info in list(wraps[target].items()):
                    if sink in wraps[fn]:
                        continue
                    params: set[int] = set()
                    for j in info.params:
                        if j < len(c.args):
                            for name in idents_in(c.args[j]):
                                params |= flow.get(name, set())
                    if params:
                        wraps[fn][sink] = WrapInfo(
                            sink, params,
                            [(fn.file.rel, c.line, f"{fn.base}() forwards its parameter to {target.base}()")]
                            + info.chain)
                        changed = True
            if not changed:
                break
        result = dict(wraps)
        self._wrap_cache[sinks] = result
        return result

    # ------------------------------------------------------- allocations
    @staticmethod
    def alloc_kind(expr: dict | None) -> str | None:
        e = unwrap(expr)
        if not e:
            return None
        if e.get("kind") == "Call" and callee(e) in MALLOC_FAMILY:
            return "malloc"
        if e.get("kind") == "New":
            return "new[]" if has(e, "array") else "new"
        return None

    def allocators(self) -> dict[FuncInfo, AllocInfo]:
        """Functions that return freshly allocated memory (allocator wrappers)."""
        if self._allocators is not None:
            return self._allocators
        allocs: dict[FuncInfo, AllocInfo] = {}
        all_funcs = [fn for f in self.files.values() for fn in f.funcs]
        for _ in range(4):
            changed = False
            for fn in all_funcs:
                if fn in allocs or fn.body is None:
                    continue
                local_alloc: dict[str, tuple[str, int]] = {}
                for n in walk_no_lambda(fn.body):
                    k = n.get("kind")
                    if k == "VarDecl" and kids(n):
                        kind = self.alloc_kind(kids(n)[0]) or self._wrapper_kind(fn.file, kids(n)[0], allocs)
                        if kind:
                            local_alloc[n.get("name", "")] = (kind, n.get("line", 0))
                    elif k == "Assign" and len(kids(n)) == 2 and kids(n)[0].get("kind") == "Ident":
                        kind = self.alloc_kind(kids(n)[1]) or self._wrapper_kind(fn.file, kids(n)[1], allocs)
                        if kind:
                            local_alloc[base_name(kids(n)[0].get("name", ""))] = (kind, n.get("line", 0))
                for n in walk_no_lambda(fn.body):
                    if n.get("kind") != "Return" or not kids(n):
                        continue
                    e = unwrap(kids(n)[0])
                    kind = self.alloc_kind(e) or self._wrapper_kind(fn.file, e, allocs)
                    line = n.get("line", 0)
                    if not kind and e and e.get("kind") == "Ident":
                        hit = local_alloc.get(base_name(e.get("name", "")))
                        if hit:
                            kind, line = hit
                    if kind:
                        allocs[fn] = AllocInfo(kind, [(fn.file.rel, line, f"{fn.base}() returns memory allocated with {kind}")])
                        changed = True
                        break
            if not changed:
                break
        self._allocators = allocs
        return allocs

    def _wrapper_kind(self, file: FileIR, expr: dict | None, allocs: dict[FuncInfo, AllocInfo]) -> str | None:
        e = unwrap(expr)
        if not e or e.get("kind") != "Call":
            return None
        for c in file.calls:
            if c.node is e:
                targets, _ = self.resolve_call(c)
                for t in targets:
                    if t in allocs:
                        return allocs[t].kind
        return None

    def frees_param(self) -> dict[FuncInfo, set[int]]:
        if self._frees is not None:
            return self._frees
        frees: dict[FuncInfo, set[int]] = {}
        for f in self.files.values():
            for fn in f.funcs:
                names = {p: i for i, p in enumerate(fn.param_names) if p}
                if not names or fn.body is None:
                    continue
                hit: set[int] = set()
                for n in walk_no_lambda(fn.body):
                    target = None
                    if n.get("kind") == "Call" and callee(n) in RELEASE_FUNCS and call_args(n):
                        target = unwrap(call_args(n)[0])
                    elif n.get("kind") == "Delete" and kids(n):
                        target = unwrap(kids(n)[0])
                    if target and target.get("kind") == "Ident":
                        nm = base_name(target.get("name", ""))
                        if nm in names:
                            hit.add(names[nm])
                if hit:
                    frees[fn] = hit
        self._frees = frees
        return frees

    def stats(self) -> dict:
        return {
            "files": len(self.files),
            "include_edges": sum(len(v) for v in self.file_includes.values()),
            "functions_defined": sum(len(v) for v in self.defs.values()),
            "call_edges": len(self.call_edges),
            "cross_file_call_edges": sum(1 for c, t in self.call_edges if t.file is not c.file),
            "external_includes": sorted({x for v in self.external_includes.values() for x in v}),
            "unresolved_includes": sorted({x for v in self.missing_includes.values() for x in v}),
        }


def attr_int(n: dict, key: str) -> int:
    try:
        return int(attr(n, key, "0") or 0)
    except ValueError:
        return 0
