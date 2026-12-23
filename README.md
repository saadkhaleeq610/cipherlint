# CipherLint

**A Multi-Context Static Security Analyzer and Cross-Language Transpiler**
Compiler Construction semester project, IIUI, Fall 2026: Tayyab Akhtar and Saad Khaleeq.

CipherLint moves security analysis into the compilation pipeline ("shift left"). It reads C/C++
sources and headers from a local folder or a public GitHub repository and checks them against
rules defined in an external header file (`sec_rules.hch`). Each finding is reported with its CWE
identifier, file, line and severity. CipherLint then writes a remediated `output.cpp` and builds it
with g++.

It also includes the code-generation half of a compiler. It generates **three-address code** and runs an
**optimiser** over it (constant folding and propagation, CSE, dead-code elimination by liveness
analysis). A **cross-language back end** translates the whole C/C++ project into a runnable **Python**
program that prints the same output as the compiled one.

```
python cipherlint.py test_project/ --mode security
```

---

## 1. Requirements

| Need | Notes |
|---|---|
| Python 3.10+ | No third-party packages. GitPython is used only if `git` is missing. |
| A C++17 compiler | **g++** is preferred. CipherLint falls back to clang++ and then MSVC (`cl.exe`, found automatically through `vcvars64.bat`). |
| git | Needed only to scan GitHub URLs. |

The C++ front-end compiles automatically on first use. To build it yourself:

```
python build.py              # auto-detects g++ -> clang++ -> MSVC
python build.py --compiler gcc
make                         # alternative for g++ users
```

On Windows you can install g++ with MSYS2 (`pacman -S mingw-w64-ucrt-x86_64-gcc`) or
`winget install BrechtSanders.WinLibs.POSIX.UCRT`.

## 2. Usage

```
python cipherlint.py <folder | file | GitHub URL> [options]

  --mode security|optimize|strict   analysis context (default: security)
  --rules FILE                      rule file (default: sec_rules.hch)
  --out DIR                         output directory (default: ./cipherlint_out)
  --branch NAME                     branch to clone for GitHub targets
  --exclude GLOB                    skip matching files/dirs (repeatable)
  --no-fix / --no-build             skip the Safe-Fix transpiler / the g++ build
  --compiler gcc|clang|msvc         force a compiler
  --fail-on SEVERITY                exit 1 if a finding of that severity or worse exists (CI use)
  --limit N                         show at most N findings on the console
  --emit python,tac                 code generation: C/C++ -> Python translation and/or three-address
                                    code + optimiser (--mode optimize always emits tac)
  --list-rules                      print the rule table loaded from the .hch file
  --show tokens|ast|symbols|tac FILE  print one file's tokens, AST, symbol table or TAC
```

Exit codes: `0` success, `1` findings at or above `--fail-on`, `2` invalid input (bad path, bad
URL, bad rule file, no C/C++ files), `3` internal or front-end failure.

Outputs in `cipherlint_out/`:

| File | Contents |
|---|---|
| `audit_report.html` | Standalone report: score gauge, severity summary, CWE table, filterable findings, cross-file links, Safe-Fix and build results, rules evaluated |
| `cipherlint_report.json` | Everything above as project-level JSON |
| `ir/*.json`, `ir/scan_manifest.tsv` | Per-file JSON produced by the C++ front-end, and the file queue |
| `fixed/` | Mirror of the project; affected files carry the Safe-Fix rewrites |
| `output.cpp` | Single-translation-unit build of the fixed project |
| `cipherlint_fixed(.exe)`, `build.log` | Binary built from `output.cpp`, and the compiler log |
| `tac/output.tac`, `tac/output.unoptimized.tac` | Three-address code after and before optimisation (`--emit tac`) |
| `python/output.py` | Whole project translated to Python (`--emit python`) |

The original sources are never modified.

## 3. Demo script (proposal section 10)

```
# 1. security: CWE findings across files, low health score
python cipherlint.py test_project/ --mode security

# 2. the same project in the other two contexts gives different findings and scores
python cipherlint.py test_project/ --mode optimize
python cipherlint.py test_project/ --mode strict
python cipherlint.py tests/projects/strict_errors --mode strict      # syntax / undeclared / dead code

# 3. a public GitHub repository (cloned to a temp folder, removed afterwards)
python cipherlint.py https://github.com/jarro2783/cxxopts --mode security --limit 10
python cipherlint.py no/such/folder                       # clear error, exit 2
python cipherlint.py https://github.com/nobody/does-not-exist-xyz

# 4. open the report, inspect output.cpp, run the fixed binary (the overflow is gone)
start cipherlint_out\audit_report.html                    # Windows (xdg-open / open elsewhere)
cipherlint_out\cipherlint_fixed.exe AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

# 5. add a rule to sec_rules.hch and re-run: the new rule fires without code changes
#    RULE R330_01 { cwe: CWE-330, title: "Weak PRNG", severity: LOW, scope: file,
#                   match: call(rand|srand), message: "rand() is not cryptographically secure" }

# 6. code generation: three-address code + optimiser, and C/C++ -> Python
python cipherlint.py tests/projects/algorithms --mode optimize --emit python
python cipherlint_out/python/output.py          # same output as the compiled C++ program
python cipherlint.py tests/projects/algorithms/mathlib.cpp --show tac

# compiler phases, one at a time
python cipherlint.py test_project/util.cpp --show tokens
python cipherlint.py test_project/util.cpp --show ast
python cipherlint.py test_project/util.cpp --show symbols
python cipherlint.py --list-rules
```

The demo project `test_project/` contains every planted flaw from the proposal:

| File | Flaw | Detected as |
|---|---|---|
| `vulnerable.cpp` | `gets`, `strcpy`/`strcat` into small arrays | CWE-120 (CRITICAL / HIGH) |
| `vulnerable.cpp` | `admin_password = "hunter2"`, `strcmp(pass, "letmein99")` | CWE-798 |
| `config.h` | `#define API_KEY "AKIA..."`, consumed by `main.cpp` | CWE-798, header-propagated |
| `util.cpp` + `main.cpp` | `run_cmd()` wraps `system()`; `main` calls it with user input | CWE-78, cross-file |
| `util.cpp` + `main.cpp` | `make_buffer()` allocates; `main` never frees | CWE-401, cross-scope |
| `vulnerable.cpp` | `printf(greeting)`, `malloc(count * sizeof(int))`, unchecked `malloc`, `fopen(path)` built from input | CWE-134, CWE-190, CWE-476, CWE-22 |
| `vulnerable.cpp` | `strlen` in a loop condition, loop-invariant `scale * offset`, unused function, vector passed by value | optimize: P01, P02, P04, P05 |
| `main.cpp`, `vulnerable.cpp` | uninitialised `retries`, `if (mode = 2)`, missing braces, missing return | strict: S03, S05, S06, S04 |

Every flaw is tagged in the source with `// @expect <mode>:<CWE or rule>`, and the test suite checks
each tag. `tests/projects/clean_project` must produce **zero** findings in all three modes.

## 4. Architecture

```
 folder | GitHub URL ──► ingest.py ──► scan manifest ──► C++ front-end (bin/cipherlint_frontend)
                          (clone, discover)               lexer ─► recursive-descent parser ─► AST
 sec_rules.hch ──► hch.py (pre-processor)                 ─► per-file symbol table ─► JSON bridge
                     │ rule table                                        │ ir/*.json
                     ▼                                                   ▼
               engine.py (Multi-Context Engine) ◄──────── graph.py (project symbol + dependency graph)
                --mode security | optimize | strict          file_includes · func_sinks · call_graph
                     │ CWE findings ─► scoring.py (health score)
          ┌──────────┴──────────┐
     report.py               transpiler.py ─► fixed/ + output.cpp ─► builder.py ─► g++ ─► binary
  CLI dashboard, HTML, JSON
```

| Compiler phase | Where |
|---|---|
| Lexical analysis | `frontend/src/lexer.cpp`: keywords, identifiers, literals (raw and prefixed strings), operators, preprocessor lines; line/column spans |
| Syntax analysis | `frontend/src/parser.cpp`: recursive descent with precedence climbing and panic-mode error recovery |
| Semantic analysis | `frontend/src/semantic.cpp`: scoped symbol table, def/use, uninitialised reads, unresolved names, return-path analysis; `cipherlint/graph.py`: cross-translation-unit linking |
| Intermediate representation | JSON AST bridge (`frontend/src/json.cpp`, schema below); three-address code (`cipherlint/tac.py`) |
| Code optimisation | `cipherlint/tac.py`: basic blocks, CFG, data-flow analyses and optimisation passes |
| Code generation | `cipherlint/pygen.py`: C/C++ → Python back end; `transpiler.py`: Safe-Fix C++ → C++ rewriting into `output.cpp`, compiled by `builder.py` |

### Supported grammar

The core subset from the proposal (section 5.3) is implemented exactly:

```
program    ::= { declaration | function }
function   ::= type ID "(" [ params ] ")" block
block      ::= "{" { statement } "}"
statement  ::= declaration | assignment ";" | call ";" | if_stmt | while_stmt | for_stmt | return_stmt | block
if_stmt    ::= "if" "(" expr ")" statement [ "else" statement ]
while_stmt ::= "while" "(" expr ")" statement
expr       ::= term { ( "+" | "-" | "==" | "<" | "&&" | "||" ) term }
```

So that real projects can be scanned, the parser also accepts a pragmatic superset: all C operators
with standard precedence, casts, `sizeof`, `new`/`delete`, `do`/`switch`/range-`for`/`try`,
structs, classes, enums, namespaces, template headers, lambdas, initializer lists and structured
bindings. Anything it cannot parse is reported as a diagnostic, skipped up to the next `;` or `}`,
and parsing continues.

## 5. Rule DSL (`.hch`)

```
CONTEXT security {
    RULE R78_01 {
        cwe: CWE-78, title: "OS Command Injection", severity: HIGH, scope: file,
        match: call(system|popen) && arg(0, nonconst),
        message: "command interpreter invoked with a non-constant command string",
        fix: "validate the input against an allow-list",
        rewrite: rename(cl_safe_$)
    }
}
```

```
rule_block ::= "CONTEXT" ID "{" { rule } "}"
rule       ::= "RULE" ID "{" field { "," field } "}"
field      ::= cwe: CWE-n|NONE | title: STRING | severity: CRITICAL|HIGH|MEDIUM|LOW
             | scope: file|project | match: cond { "&&" cond } | message: STRING
             | fix: STRING | rewrite: action | enabled: true|false
cond       ::= [ "!" ] NAME "(" [ arg { "," arg } ] ")"
```

`//` and `/* */` comments and `#` lines (for example `#pragma once`) are allowed. Errors are
reported as `file:line:col: message`, and the scan stops before any analysis runs.

**Match conditions.** The first non-negated generator produces candidate sites and the other
conditions filter them.

| Condition | Meaning |
|---|---|
| `call(f\|g\|.m)` | call to `f` or `g` (also `new`, `new[]`, and constructor declarations such as `std::ifstream f(p)`); `.m` matches member calls |
| `arg(I, KIND)` | argument `I` (number, `fmt`, `any`, `last`) is `literal`, `nonliteral`, `const`, `nonconst`, `arith`, `ident`, or matches `"regex"` |
| `literal("re")` | string literal or macro value matching the regex |
| `named_literal("re")` | variable, macro or comparison whose name matches is set to (or compared with) a literal |
| `unchecked(f\|…)` | pointer returned by `f` (or by a project wrapper of it) is dereferenced before a NULL check |
| `leak(f\|…)` | allocation with no release on the function's paths that does not escape; follows allocator wrappers across files |
| `xfile_call(sink\|…)` | call to a function defined in another file that forwards a non-constant argument to `sink` |
| `copy_fits()`, `unguarded("re")`, `in_loop()` | filters: copy provably fits the array / no matching check earlier in the function / inside a loop |
| `includes(FILE)`, `defined_in(GLOB)` | file-level filters (`includes` also works as a generator) |
| `loop_cond_call(f)`, `loop_invariant()`, `unused_var()`, `unused_func()`, `byvalue_param("re")` | performance context |
| `syntax_error()`, `undeclared()`, `uninitialized()`, `missing_return()`, `assign_in_cond()`, `missing_braces()`, `unreachable()` | strict context |

`scope: project` rules see the whole-project graph (cross-file calls, wrappers, project-wide macros).
`scope: file` rules see one file at a time.

**Rewrite actions** (Safe-Fix):

| Action | Effect |
|---|---|
| `rename(cl_safe_$)` | `strcpy`, `strcat`, `gets`, `sprintf` become bounded template wrappers (destination must be an array); `cl_safe_strcpy` fails closed: input that does not fit prints an error and exits, and the Safe-Fix record and the line comment say so; `system`/`popen` refuse shell metacharacters |
| `format_literal` | `printf(msg)` becomes `printf("%s", msg)` |
| `bound_format` | `scanf("%s", buf)` becomes `scanf("%63s", buf)` |
| `env_secret` | literal credential becomes `cl_secret("NAME")` (read from the environment) |
| `null_check` | allocation becomes `cl_require(alloc, "malloc()")` (clean exit on NULL) |
| `checked_mul` | `n * size` becomes `cl_checked_mul(n, size)` |
| `wrap_arg(i, f)` | argument `i` becomes `f(arg)`, e.g. `cl_safe_path` (rejects `..` and absolute paths) |
| `add_release` | inserts `free`/`delete`/`delete[]` before every return after the allocation |

When a rewrite cannot be applied safely (for example, a destination of unknown size), the finding is
marked **manual review** and a comment is left on that line. The runtime helpers are injected as a
guarded prelude at the top of each fixed file.

## 6. Intermediate code and optimisation (`--emit tac`)

Every function in the project is lowered to quadruples (Dragon Book, ch. 6):

```
func power(base, exp)                        func power(base, exp)      # after optimisation
    result = 1                                   result = 1
    t1 = 2 * 3                               L1:
    unused_scale = t1 + 3                        t3 = exp == 0
L1:                                              if t3 goto L3
    t3 = exp == 0                                result = result * base
    ifFalse t3 goto L5                           exp = exp - 1
    goto L3                                      t6 = exp > 0
L5:                                              if t6 goto L1
    result = result * base                   L3:
    ...                                          return result
```

- **Code generation:** `&&` and `||` use short-circuit jumping code. Loops get break and continue
  labels, and `switch` becomes a comparison chain. Each `case` keeps C's fall-through.
- **Optimiser:** the code is split into basic blocks (leaders algorithm) and a control-flow graph is
  built. The passes run until nothing changes:
  - constant folding with C semantics (`-7/2 = -3`) and algebraic simplification
  - global constant propagation (iterative data-flow over the CFG, with aliasing handled
    conservatively)
  - copy propagation and local common-subexpression elimination
  - branch folding, unreachable-code elimination, jump inversion and dead-jump removal
  - dead-code elimination using live-variable analysis
- **Correctness check:** the test suite runs a small TAC interpreter and confirms that the optimised
  code computes the same results as the unoptimised code.

## 7. Cross-language back end: C/C++ → Python (`--emit python`)

The whole project (all files, including cross-file calls, globals, structs, enums and `#define`
constants) becomes one runnable module, `python/output.py`. Translation is type-directed so that C
semantics survive the change of language:

| C/C++ | Python |
|---|---|
| `a / b`, `a % b` on integers | `crt.idiv` / `crt.imod`: truncate toward zero, as in C |
| `char` values and `'a'` | integers (`ord('a')`); `%c` and `cout` print them as characters |
| `char buf[N]`, `strcpy`, `strlen` | `bytearray(N)` with a NUL terminator; overflowing it raises `RuntimeError` |
| arrays, `int*` parameters, `std::vector` | lists (passed by reference) |
| `struct` | `@dataclass`, deep-copied on by-value assignment and parameter passing |
| `for (int i = a; i < b; i++)` | `for i in range(a, b)` when provably equivalent; otherwise `while`, with the step repeated before every `continue` |
| `do { } while (c)`, `switch`, `static` locals, globals | flag loop, `if`/`elif` chain, module-level variables with `global` |
| `printf`, `scanf`, `cout`, `cin`, `fopen`, `<math.h>`, `<ctype.h>`, `<string.h>` | the `crt` runtime embedded in the output |

Constructs with no faithful equivalent (pointer arithmetic, `&` of a scalar, non-const references,
`goto`, exceptions, class methods) are never guessed. The function becomes a stub that raises
`NotImplementedError`, and the reason appears in the report. `tests/projects/algorithms` is a
three-file program that uses recursion, 2-D arrays, structs, enums, `switch`, `do`/`while`, static
locals, `std::string` and `std::vector`. The test suite checks that its Python translation prints
exactly what the g++/MSVC binary prints.

## 8. CWE coverage and scoring

| CWE | Weakness | Rules |
|---|---|---|
| CWE-120 | Classic buffer overflow | R120_01–05 |
| CWE-78 | OS command injection | R78_01 (direct), R78_02 (cross-file) |
| CWE-798 | Hard-coded credentials | R798_01 (named), R798_02 (key formats) |
| CWE-476 | NULL pointer dereference | R476_01 |
| CWE-190 | Integer overflow in allocation size | R190_01 |
| CWE-22 | Path traversal | R22_01 |
| CWE-134 | Externally-controlled format string | R134_01 |
| CWE-401 | Memory leak | R401_01 |

```
Score = max(0, 100 - (10 x CRITICAL + 7 x HIGH + 4 x MEDIUM + 1 x LOW))
90-100 Excellent · 75-89 Good · 50-74 Needs Improvement · 25-49 High Risk · 0-24 Critical Risk
(any CRITICAL finding caps the label at High Risk)
```

Each mode applies the formula to its own findings. Duplicate findings for the same CWE on the same
line are merged. A finding is **Potential** rather than Confirmed when resolution is uncertain, for
example ambiguous duplicate definitions, a callee with no visible declaration, ownership passed to an
unknown function, or advanced C++ in a file with parse diagnostics.

## 9. JSON IR schema (`cipherlint-ir/1`)

One record per file, written by the front-end:

```jsonc
{
  "schema": "cipherlint-ir/1", "file": "...", "file_type": "source|header",
  "uses_advanced_cpp": false, "token_count": 502,
  "tokens":   [["KEYWORD","int",13,1], ...],                // kind, text, line, col
  "includes": [{"path":"util.h","system":false,"line":7}],
  "macros":   [{"name":"API_KEY","value":"\"AKIA...\"","function_like":false,"line":6}],
  "functions":[{"name":"run_cmd","return_type":"int","params":[...],"definition":true,
                "static":false,"method":false,"always_returns":true,"line":7,"end_line":9}],
  "globals":  [...], "records": [...],
  "symbols":  [{"name":"buf","kind":"variable","type":"char","scope":"local","function":"f",
                "pointer":1,"array":false,"initialized":true,"uses":3,"assigns":0,"line":12}],
  "calls":    [{"callee":"system","function":"run_cmd","line":8,"argc":1,"member":false}],
  "unresolved":[{"name":"make_buffer","call":true,"line":19,"function":"main"}],
  "uninitialized_uses":[{"name":"retries","line":24,"decl_line":23,"function":"main"}],
  "errors":   [{"phase":"parser","line":5,"col":23,"message":"expected ';' ..."}],
  "ast_summary": {"nodes":812,"statements":96,"functions":12,"max_depth":14},
  "ast": {"kind":"TranslationUnit","line":1,"col":1,"end_line":..,"end_col":..,"children":[...]}
}
```

Every AST node has `kind`, an optional `name`/`type`/`value`, a byte-accurate span and `attrs`.
`Call` children are `[callee, arg0, arg1, ...]`. `If` children are `[cond, then, else?]`. `For`
children are `[init, cond, step, body]`.

## 10. Project layout

```
cipherlint.py          entry point                 sec_rules.hch      rule definitions (DSL)
build.py, Makefile     build the C++ front-end     test_project/      demo project (planted flaws)
frontend/src/          token.h lexer.* parser.* ast.h semantic.* json.* main.cpp
cipherlint/            ingest.py frontend.py ir.py graph.py hch.py conditions.py engine.py
                       scoring.py transpiler.py builder.py toolchain.py report.py cli.py
                       tac.py (TAC + optimiser) pygen.py (C/C++ -> Python) backends.py
tests/                 test_cipherlint.py, projects/{clean_project, strict_errors, advanced_cpp, algorithms}
```

## 11. Tests

```
python -m unittest discover -s tests -v
```

There are 41 tests. The original 30 cover the lexer, the parser on modern C++, the JSON schema, DSL validation
errors, adding a new rule, every `@expect` tag, zero findings on the clean project, distinct results
per mode, cross-file, header-propagated and cross-scope findings, deduplication, the score formula
and bands, GitHub URL parsing, invalid inputs, and an end-to-end run. The end-to-end test runs the
Safe-Fix output, builds the binary, feeds it oversized input and a shell-injection attempt, and
checks that the original sources are unchanged. Back-end tests check that TAC optimisation preserves
behaviour (via the interpreter), that a constant program folds to a single `return 10`, that C
division semantics hold, that the Python translation of the algorithms project matches the native
binary's output exactly, and that untranslatable code becomes explained stubs.

The other 11 are regression tests added during development, one for each defect fixed after review:
a missing branch reported as a branch error, symlinks and Windows folder junctions not followed, a
scan with no analysable file not shown as clean, findings in files with parse errors keeping their
score, hard-coded secrets masked in every report, cloned repositories not compiled by default (and
the skip reported), and secret masking at unit level. The end-to-end test also checks that the
Safe-Fix `strcpy` wrapper stops the program on oversized input. On Windows the symlink test is
skipped unless the user may create symbolic links.

## 12. Scope limitations

Analysis works at the token, pattern and AST level on a targeted subset of C/C++ (`.cpp .cc .cxx
.h .hpp`). It covers the eight CWE categories implemented as `.hch` rules. Full data-flow and taint
analysis, template instantiation, macro expansion, preprocessor condition evaluation (all `#if`
branches are parsed, except `#if 0`) and the complete ISO C++ grammar are out of scope. Constructs
the parser cannot handle are reported and skipped. Because this is conservative static analysis,
false positives, false negatives and incomplete cross-file resolution are possible. The health score
is a prioritisation metric, not a proof of exploitability. The Python back end covers the C subset
plus common `std::string`, `std::vector` and iostream use. It does not model integer overflow
(Python integers are unbounded), and `rand()` follows the MSVC generator.

## 13. Division of labour (proposal section 8)

| Member | Components |
|---|---|
| Tayyab Akhtar | `.hch` DSL and pre-processor (`hch.py`, `sec_rules.hch`); C++ lexer (`lexer.*`, `token.h`); the eight security rule families and their conditions; CWE mapping and scoring (`engine.py`, `scoring.py`); CLI with folder/GitHub ingestion (`cli.py`, `ingest.py`) |
| Saad Khaleeq | C++ parser, symbol table and JSON bridge (`parser.*`, `semantic.*`, `json.*`, `main.cpp`); project graph (`graph.py`); performance and strict rules; Safe-Fix transpiler and build (`transpiler.py`, `builder.py`, `toolchain.py`); dashboard and HTML report (`report.py`) |
| Both | Three-address code and optimiser (`tac.py`), C/C++ → Python back end (`pygen.py`, `backends.py`), test suite and test projects, reviews, final report, demo |

## 14. License

CipherLint is open source under the [MIT License](LICENSE). Anyone may use, copy, modify and
distribute it, provided the copyright notice and the license text are kept in all copies.

Copyright (c) 2026 Tayyab Akhtar and Saad Khaleeq.
