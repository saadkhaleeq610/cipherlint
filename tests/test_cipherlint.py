"""CipherLint test suite.  Run with:  python -m unittest discover -s tests -v

Source lines in the test projects carry "@expect <mode>:<CWE-n | rule id>"
tags; every tag must be matched by a finding of that mode on that line.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cipherlint import cli, scoring  # noqa: E402
from cipherlint.engine import Engine  # noqa: E402
from cipherlint.frontend import FRONTEND_BIN, ensure_frontend, run_frontend  # noqa: E402
from cipherlint.graph import ProjectGraph  # noqa: E402
from cipherlint.hch import HchError, load_rules, parse_rules  # noqa: E402
from cipherlint.ingest import IngestError, clone_repository, discover, parse_github_url, prepare  # noqa: E402
from cipherlint.toolchain import find_compiler  # noqa: E402

RULES = ROOT / "sec_rules.hch"
DEMO = ROOT / "test_project"
PROJECTS = ROOT / "tests" / "projects"
EXPECT = re.compile(r"@expect\s+(\w+):(\S+)")


def analyse(target: Path, mode: str, rules: Path = RULES):
    table = load_rules(rules)
    ws = prepare(str(target))
    tmp = Path(tempfile.mkdtemp(prefix="cl_test_"))
    try:
        parsed = run_frontend(ws, tmp / "ir")
        graph = ProjectGraph(parsed.files)
        return Engine(table, graph, mode).run(), parsed
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def expectations(project: Path):
    out = []
    for f in sorted(project.rglob("*")):
        if f.suffix not in (".cpp", ".h", ".hpp"):
            continue
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            for mode, ident in EXPECT.findall(line):
                out.append((mode, f.relative_to(project).as_posix(), i, ident))
    return out


def run_cli(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(args) + ["--no-color"])
    return code, out.getvalue(), err.getvalue()


class FrontendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_frontend()

    def frontend(self, *args):
        return subprocess.run([str(FRONTEND_BIN), *args], capture_output=True, text=True)

    def test_lexer_tokens_have_line_numbers(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.cpp"
            p.write_text('int main() {\n  return x >>= 2; // c\n  const char* s = "a\\"b";\n}\n')
            res = self.frontend("--print-tokens", str(p))
            self.assertIn("OP       >>=", res.stdout)
            self.assertRegex(res.stdout, r"3:\d+\s+STRING\s+\"a\\\"b\"")
            self.assertIn("KEYWORD  return", res.stdout)

    def test_modern_cpp_parses_without_errors(self):
        for f in (PROJECTS / "advanced_cpp").iterdir():
            res = self.frontend("--print-symbols", str(f))
            self.assertNotIn("syntax error", res.stderr, f.name)

    def test_syntax_error_reported_with_position(self):
        res = self.frontend("--print-ast", str(PROJECTS / "strict_errors" / "broken.cpp"))
        self.assertRegex(res.stderr, r"broken\.cpp:5:\d+: syntax error: expected ';'")

    def test_json_bridge_schema(self):
        res = self.frontend(str(DEMO / "util.cpp"))
        data = json.loads(res.stdout)
        for key in ("schema", "includes", "functions", "globals", "symbols", "calls",
                    "unresolved", "uninitialized_uses", "errors", "ast"):
            self.assertIn(key, data)
        self.assertEqual(data["schema"], "cipherlint-ir/1")
        self.assertIn("run_cmd", [f["name"] for f in data["functions"]])


class RuleDslTests(unittest.TestCase):
    def test_rule_table_loads(self):
        table = load_rules(RULES)
        self.assertEqual({"security", "optimize", "strict"}, set(table.contexts))
        cwes = {r.cwe for r in table.for_mode("security")}
        self.assertTrue({"CWE-120", "CWE-78", "CWE-798", "CWE-476", "CWE-190", "CWE-22",
                         "CWE-134", "CWE-401"} <= cwes)
        self.assertTrue(all(r.cwe is None for r in table.for_mode("optimize")))

    def assertHchError(self, text: str, fragment: str):
        with self.assertRaises(HchError) as cm:
            parse_rules(text, "bad.hch")
        self.assertIn(fragment, str(cm.exception))

    def test_errors_are_reported(self):
        base = 'CONTEXT security { RULE X1 { cwe: CWE-1, title: "t", severity: HIGH, scope: file, ' \
               'match: %s, message: "m" } }'
        self.assertHchError(base % "nosuch(x)", "unknown condition")
        self.assertHchError(base.replace("HIGH", "URGENT") % "call(f)", "severity must be")
        self.assertHchError(base.replace("CWE-1", "NONE") % "call(f)", "must carry a CWE")
        self.assertHchError(base % "xfile_call(system)", "requires 'scope: project'")
        self.assertHchError(base % 'literal("(")', "invalid regular expression")
        self.assertHchError(base % "!call(f)", "non-negated")
        self.assertHchError('CONTEXT security { RULE X { title: "t" } }', "missing required field")
        self.assertHchError('CONTEXT security { RULE X { title: "t", ', "bad.hch:1:")

    def test_new_rule_is_picked_up_without_code_changes(self):
        with tempfile.TemporaryDirectory() as d:
            rules = Path(d) / "rules.hch"
            rules.write_text(RULES.read_text(encoding="utf-8").replace(
                "CONTEXT security {",
                'CONTEXT security {\n RULE R330_01 { cwe: CWE-330, title: "Weak PRNG", severity: LOW,'
                ' scope: file, match: call(rand|srand), message: "rand() is not cryptographically secure" }',
                1), encoding="utf-8")
            proj = Path(d) / "proj"
            proj.mkdir()
            (proj / "r.cpp").write_text("#include <cstdlib>\nint token() { return rand(); }\n")
            findings, _ = analyse(proj, "security", rules)
            self.assertEqual([(f.cwe, f.line) for f in findings], [("CWE-330", 2)])


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = {}
        for project in (DEMO, PROJECTS / "strict_errors", PROJECTS / "clean_project"):
            for mode in ("security", "optimize", "strict"):
                cls.results[(project.name, mode)] = analyse(project, mode)[0]

    def check_expectations(self, project: Path):
        exp = expectations(project)
        self.assertTrue(exp)
        for mode, file, line, ident in exp:
            found = self.results[(project.name, mode)]
            ok = any(f.file == file and f.line == line and (f.cwe == ident or ident in f.rule_ids)
                     for f in found)
            self.assertTrue(ok, f"missing {mode}:{ident} at {file}:{line}")

    def test_demo_project_expectations(self):
        self.check_expectations(DEMO)

    def test_strict_project_expectations(self):
        self.check_expectations(PROJECTS / "strict_errors")

    def test_clean_project_has_no_findings(self):
        for mode in ("security", "optimize", "strict"):
            found = self.results[("clean_project", mode)]
            self.assertEqual([], [(f.rule_id, f.file, f.line) for f in found], mode)

    def test_modes_give_different_findings_and_scores(self):
        sets = {m: {(f.rule_id, f.file, f.line) for f in self.results[("test_project", m)]}
                for m in ("security", "optimize", "strict")}
        self.assertTrue(sets["security"].isdisjoint(sets["optimize"]))
        self.assertTrue(sets["optimize"].isdisjoint(sets["strict"]))
        scores = {m: scoring.summarize(self.results[("test_project", m)])["score"] for m in sets}
        self.assertEqual(len(set(scores.values())), 3, scores)

    def test_cross_file_command_injection(self):
        f = next(f for f in self.results[("test_project", "security")]
                 if f.cwe == "CWE-78" and f.file == "main.cpp")
        self.assertIn("R78_02", f.rule_ids)
        self.assertTrue(any(r["file"] == "util.cpp" for r in f.related))

    def test_header_propagated_credential(self):
        f = next(f for f in self.results[("test_project", "security")] if f.file == "config.h")
        self.assertEqual(f.severity, "CRITICAL")
        self.assertTrue(any(r["file"] == "main.cpp" for r in f.related))

    def test_cross_scope_leak(self):
        f = next(f for f in self.results[("test_project", "security")]
                 if f.cwe == "CWE-401" and f.file == "main.cpp")
        self.assertTrue(any(r["file"] == "util.cpp" for r in f.related))

    def test_duplicates_are_merged(self):
        keys = [(f.cwe or f.rule_id, f.file, f.line) for f in self.results[("test_project", "security")]]
        self.assertEqual(len(keys), len(set(keys)))


class ScoringTests(unittest.TestCase):
    def test_mask_literals(self):
        from cipherlint.conditions import mask_literals
        self.assertEqual(mask_literals('const char* k = "hunter2";'), 'const char* k = "hu***r2";')
        self.assertEqual(mask_literals('#define KEY "abc"'), '#define KEY "***"')
        self.assertEqual(mask_literals('f("ab\\"cdef", x);'), 'f("ab****ef", x);')   # escaped quote stays inside
        self.assertEqual(mask_literals("int x = 3;"), "int x = 3;")

    def test_formula_and_bands(self):
        self.assertEqual(scoring.health_score({"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}), 100)
        self.assertEqual(scoring.health_score({"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}),
                         100 - (10 + 14 + 12 + 4))
        self.assertEqual(scoring.health_score({"CRITICAL": 20, "HIGH": 0, "MEDIUM": 0, "LOW": 0}), 0)
        none = {"CRITICAL": 0}
        self.assertEqual(scoring.risk_band(95, none), "Excellent")
        self.assertEqual(scoring.risk_band(80, none), "Good")
        self.assertEqual(scoring.risk_band(60, none), "Needs Improvement")
        self.assertEqual(scoring.risk_band(30, none), "High Risk")
        self.assertEqual(scoring.risk_band(10, none), "Critical Risk")
        self.assertEqual(scoring.risk_band(90, {"CRITICAL": 1}), "High Risk")

    def test_analysis_status_and_not_analysed_band(self):
        from types import SimpleNamespace
        self.assertEqual(scoring.analysis_status([{"errors": 0}]), "Complete")
        self.assertEqual(scoring.analysis_status([{"errors": 0}, {"errors": 2}]), "Partial")
        self.assertEqual(scoring.analysis_status([{"errors": 1}]), "Not analysed")
        self.assertEqual(scoring.analysis_status([]), "Not analysed")
        broken = scoring.summarize([], [{"errors": 1}])
        self.assertEqual((broken["band"], broken["score"]), ("Not analysed", 100))
        self.assertEqual(scoring.summarize([], [{"errors": 0}])["band"], "Excellent")
        self.assertTrue(scoring.summarize([SimpleNamespace(severity="CRITICAL")])["critical_findings_present"])
        self.assertFalse(scoring.summarize([])["critical_findings_present"])

    def test_findings_in_files_with_parse_errors_keep_the_score(self):
        # Issue #6: the parser recovers from errors, so real findings must not be hidden as "Not analysed".
        from types import SimpleNamespace
        sm = scoring.summarize([SimpleNamespace(severity="HIGH")], [{"errors": 1}])
        self.assertEqual((sm["status"], sm["band"], sm["score"]), ("Partial", "Excellent", 93))
        self.assertEqual((sm["files_with_errors"], sm["files_total"]), (1, 1))


class IngestTests(unittest.TestCase):
    def test_github_url_forms(self):
        self.assertEqual(parse_github_url("https://github.com/a/b")[0], "https://github.com/a/b.git")
        self.assertEqual(parse_github_url("github.com/a/b.git")[0], "https://github.com/a/b.git")
        self.assertEqual(parse_github_url("https://github.com/a/b/tree/dev/src")[1:], ("dev", "src"))
        self.assertIsNone(parse_github_url("https://gitlab.com/a/b"))

    def test_invalid_inputs(self):
        with self.assertRaisesRegex(IngestError, "does not exist"):
            prepare("no/such/folder")
        with self.assertRaisesRegex(IngestError, "not a valid public GitHub"):
            prepare("https://example.com/repo")
        with self.assertRaisesRegex(IngestError, "not a supported"):
            prepare(str(ROOT / "sec_rules.hch"))

    def test_missing_branch_is_reported_as_branch_not_repository(self):
        # Regression: a missing branch was reported as "repository not found or not public".
        if shutil.which("git") is None:
            self.skipTest("git not installed")
        repo = Path(tempfile.mkdtemp(prefix="cl_repo_"))
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True, env=env)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "--allow-empty", "-m", "init"],
                       check=True, env=env)
        try:
            dest = Path(tempfile.mkdtemp(prefix="cl_clone_")) / "x"
            with self.assertRaisesRegex(IngestError, "branch 'no-such-branch' not found"):
                clone_repository(str(repo), "no-such-branch", dest)
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def test_symlinked_files_are_not_followed(self):
        # Regression: a symlink pointing outside the project must not be scanned.
        outside = Path(tempfile.mkdtemp(prefix="cl_outside_"))
        project = Path(tempfile.mkdtemp(prefix="cl_project_"))
        try:
            (outside / "secret.cpp").write_text('static const char* token = "hunter2";\n')
            (project / "real.cpp").write_text("int main() { return 0; }\n")
            try:
                os.symlink(outside / "secret.cpp", project / "link.cpp")
            except OSError:
                self.skipTest("creating symbolic links needs extra privileges on this system")
            self.assertEqual([p.name for p in discover(project)], ["real.cpp"])
        finally:
            shutil.rmtree(outside, ignore_errors=True)
            shutil.rmtree(project, ignore_errors=True)

    @unittest.skipUnless(sys.platform == "win32", "folder junctions exist only on Windows")
    def test_folder_junctions_are_not_followed(self):
        # Issue #7: a junction is not a symlink, and os.walk walks into it.
        outside = Path(tempfile.mkdtemp(prefix="cl_outside_"))
        project = Path(tempfile.mkdtemp(prefix="cl_project_"))
        junction = project / "linkdir"
        try:
            (outside / "secret.cpp").write_text("int leaked() { return 0; }\n")
            (project / "real.cpp").write_text("int main() { return 0; }\n")
            made = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
                                  capture_output=True, text=True)
            if made.returncode != 0:
                self.skipTest("could not create a folder junction: " + made.stdout + made.stderr)
            self.assertTrue((junction / "secret.cpp").exists())   # the junction really works
            self.assertEqual([p.name for p in discover(project)], ["real.cpp"])
        finally:
            if junction.exists():
                os.rmdir(junction)   # removes only the junction, never the folder it points to
            shutil.rmtree(outside, ignore_errors=True)
            shutil.rmtree(project, ignore_errors=True)

    def test_discovery_finds_all_extensions(self):
        ws = prepare(str(DEMO))
        names = sorted(p.name for p in ws.files)
        self.assertEqual(names, ["config.h", "main.cpp", "util.cpp", "util.h", "vulnerable.cpp",
                                 "vulnerable.h"])


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.out = Path(tempfile.mkdtemp(prefix="cl_e2e_"))

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def test_unanalysed_scan_is_not_reported_as_clean(self):
        broken = Path(tempfile.mkdtemp(prefix="cl_broken_"))
        try:
            (broken / "broken.cpp").write_text("this is not C++ {{{ ;;; @@@\n", encoding="utf-8")
            code, out, _ = run_cli(str(broken), "--mode", "security", "--no-fix", "--no-build",
                                   "--out", str(self.out))
            self.assertIn("No file could be analysed", out)
            self.assertNotIn("project is clean", out)
            html = (self.out / "audit_report.html").read_text(encoding="utf-8")
            self.assertIn("No file could be analysed", html)
            self.assertNotIn("No findings under this context", html)
        finally:
            shutil.rmtree(broken, ignore_errors=True)

    def test_cloned_repositories_are_not_built_by_default(self):
        from cipherlint.cli import should_build
        self.assertFalse(should_build(False, True, False))   # clone, no flag: do not compile
        self.assertTrue(should_build(False, True, True))     # clone, --build-clone: compile
        self.assertTrue(should_build(False, False, False))   # local folder: compile as before
        self.assertFalse(should_build(True, False, False))   # --no-build: never compile

    def test_skipped_clone_build_is_reported(self):
        # Issue #8: a clone that is not compiled must say so, and how to compile it.
        from unittest import mock
        from cipherlint import ingest
        copy = Path(tempfile.mkdtemp(prefix="cl_fakeclone_")) / "demo"
        shutil.copytree(DEMO, copy)

        def fake_prepare(target, branch=None, excludes=None):   # treat the copy as a GitHub clone
            ws = ingest.prepare(target, branch=branch, excludes=excludes)
            ws.is_clone, ws.url = True, "https://github.com/example/demo"
            return ws

        try:
            with mock.patch.object(cli, "prepare", fake_prepare):
                code, out, _ = run_cli(str(copy), "--mode", "security", "--out", str(self.out))
            self.assertIn("SKIPPED", out)
            self.assertIn("--build-clone", out)
            report = json.loads((self.out / "cipherlint_report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["build"]["status"], "skipped")
            self.assertFalse(list(self.out.glob("cipherlint_fixed*")), "a clone must not be compiled")
            self.assertIn("--build-clone", (self.out / "audit_report.html").read_text(encoding="utf-8"))
        finally:
            shutil.rmtree(copy.parent, ignore_errors=True)

    def test_partial_scan_keeps_score_and_says_why(self):
        # Issue #6 end to end: one syntax error plus a real overflow.
        folder = Path(tempfile.mkdtemp(prefix="cl_partial_"))
        try:
            (folder / "app.cpp").write_text(
                "#include <cstring>\n"
                "void copy_name(char* src) { char buf[8]; strcpy(buf, src); }\n"
                "int broken( { return 0; }\n", encoding="utf-8")
            code, out, _ = run_cli(str(folder), "--mode", "security", "--no-fix", "--no-build",
                                   "--out", str(self.out))
            self.assertIn("CWE-120", out)
            self.assertIn("93/100", out)
            self.assertNotIn("Not analysed", out)
            self.assertIn("Partial analysis: 1 of 1 file(s) had parse errors", out)
            html = (self.out / "audit_report.html").read_text(encoding="utf-8")
            self.assertIn("Partial analysis", html)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_cli_errors(self):
        code, _, err = run_cli("no/such/dir", "--out", str(self.out))
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)
        code, _, err = run_cli(str(DEMO), "--mode", "fast", "--out", str(self.out))
        self.assertEqual(code, 2)
        with tempfile.TemporaryDirectory() as empty:
            code, _, err = run_cli(empty, "--out", str(self.out))
            self.assertEqual(code, 2)
            self.assertIn("no C/C++", err)

    def test_security_run_with_safe_fix(self):
        before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in DEMO.iterdir()}
        build = "--no-build" if find_compiler() is None else "--fail-on=CRITICAL"
        code, out, _ = run_cli(str(DEMO), "--mode", "security", "--out", str(self.out), build)
        self.assertIn("Project Security Health Score", out)
        report = json.loads((self.out / "cipherlint_report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["health"]["score"], scoring.health_score(report["health"]["counts"]))
        self.assertTrue((self.out / "audit_report.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>"))
        output = (self.out / "output.cpp").read_text(encoding="utf-8")
        self.assertIn("cl_safe_gets(name)", output)
        self.assertNotRegex(output, r"(?<![_\w])gets\(name\)")
        self.assertIn('printf("%s", greeting)', output)
        after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in DEMO.iterdir()}
        self.assertEqual(before, after, "original sources must never be modified")
        if find_compiler() is not None:
            self.assertEqual(code, 1)  # --fail-on CRITICAL
            self.assertEqual(report["build"]["status"], "built", report["build"])
            binary = Path(report["build"]["binary"])
            stdin = "ls; rm -rf /\n" + "A" * 200 + "\n"
            run = subprocess.run([str(binary), "Bk7"], input=stdin,
                                 capture_output=True, text=True, timeout=30, cwd=self.out)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("blocked unsafe shell command", run.stderr)
            self.assertIn("Hello, " + "A" * 15 + "\n", run.stdout)   # name[16] holds 15 chars
            self.assertIn("title: Bk7\n", run.stdout)                 # fits in title[8]
            # strcpy fails closed: a title too long for title[8] stops the program, it is not cut short
            run = subprocess.run([str(binary), "B" * 60], input=stdin,
                                 capture_output=True, text=True, timeout=30, cwd=self.out)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("does not fit in a 8-byte buffer", run.stderr)
            self.assertNotIn("title: ", run.stdout)
            fixed_src = (self.out / "fixed" / "vulnerable.cpp").read_text(encoding="utf-8")
            self.assertIn("behaviour change: input too long for the buffer now stops the program", fixed_src)

    def test_hardcoded_secrets_are_never_shown_in_full(self):
        # The demo plants a password (vulnerable.cpp:11) and a fake AWS key in a macro (config.h:6).
        code, out, _ = run_cli(str(DEMO), "--mode", "security", "--no-fix", "--no-build",
                               "--out", str(self.out))
        report = json.loads((self.out / "cipherlint_report.json").read_text(encoding="utf-8"))
        html = (self.out / "audit_report.html").read_text(encoding="utf-8")
        found = {(f["file"], f["line"]): f for f in report["findings"] if f["cwe"] == "CWE-798"}
        self.assertIn(("vulnerable.cpp", 11), found)
        self.assertIn(("config.h", 6), found)
        self.assertIn('"hu***r2"', found[("vulnerable.cpp", 11)]["snippet"])
        key = found[("config.h", 6)]
        self.assertIn('"AK' + "*" * 16 + 'LE"', key["snippet"])
        self.assertIn('"AK' + "*" * 16 + 'LE"', key["explanation"])
        for secret in ("hunter2", "AKIAIOSFODNN7EXAMPLE"):
            for where, text in (("terminal", out), ("json", json.dumps(report)), ("html", html)):
                self.assertNotIn(secret, text, f"{secret} shown in full in the {where} report")

    def test_list_rules(self):
        code, out, _ = run_cli("--list-rules")
        self.assertEqual(code, 0)
        self.assertIn("R78_02", out)
        self.assertIn("CONTEXT strict", out)


def parse_project(target: Path) -> ProjectGraph:
    ws = prepare(str(target))
    tmp = Path(tempfile.mkdtemp(prefix="cl_be_"))
    try:
        return ProjectGraph(run_frontend(ws, tmp / "ir").files)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


ALGORITHMS = PROJECTS / "algorithms"


class TacTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cipherlint import tac
        cls.tac = tac
        cls.graph = parse_project(ALGORITHMS)
        files = list(cls.graph.files.values())
        cls.raw = {f.name: f for f in tac.generate_program(files, cls.graph.macros, optimize=False).functions}
        cls.opt_prog = tac.generate_program(files, cls.graph.macros, optimize=True)
        cls.opt = {f.name: f for f in cls.opt_prog.functions}

    def test_optimisation_preserves_behaviour(self):
        cases = [("gcd", [84, 36]), ("gcd", [17, 5]), ("factorial", [10]), ("fib", [20]), ("fib", [0]),
                 ("is_prime", [97]), ("is_prime", [91]), ("count_primes", [100]), ("power", [3, 5]),
                 ("power", [2, 0]), ("caesar_shift", [ord("y"), 3])]
        for name, args in cases:
            expected = self.tac.interpret(self.raw, name, args)
            self.assertEqual(self.tac.interpret(self.opt, name, args), expected, f"{name}{args}")
        self.assertEqual(self.tac.interpret(self.opt, "count_primes", [100]), 25)
        self.assertEqual(self.tac.interpret(self.opt, "caesar_shift", [ord("y"), 3]), ord("b"))

    def test_optimiser_shrinks_code_and_removes_dead_constant(self):
        self.assertLess(self.opt_prog.optimized_size, self.opt_prog.original_size)
        for k in ("constant folding", "constant propagation", "dead-code elimination"):
            self.assertGreater(self.opt_prog.stats.get(k, 0), 0, k)
        self.assertIn("unused_scale", self.raw["power"].render())
        self.assertNotIn("unused_scale", self.opt["power"].render())

    def test_constant_program_folds_to_single_return(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "k.cpp"
            src.write_text("int k(void) {\n  int a = 2 * 3;\n  int b = a + 4;\n  if (b > 5) {\n"
                           "    return b;\n  }\n  return -1;\n}\n")
            g = parse_project(src)
            prog = self.tac.generate_program(list(g.files.values()), g.macros, optimize=True)
            body = [str(i).strip() for i in prog.functions[0].code]
            self.assertEqual(body, ["return 10"])

    def test_c_division_semantics_in_folding(self):
        C = self.tac.Const
        self.assertEqual(self.tac.c_binop("/", C(-7, "int"), C(2, "int")).value, -3)
        self.assertEqual(self.tac.c_binop("%", C(-7, "int"), C(2, "int")).value, -1)
        self.assertEqual(self.tac.c_binop("/", C(7.0, "float"), C(2, "int")).value, 3.5)
        self.assertIsNone(self.tac.c_binop("/", C(1, "int"), C(0, "int")))


class PythonBackendTests(unittest.TestCase):
    def translate(self, project: Path) -> tuple[str, object]:
        from cipherlint import backends
        g = parse_project(project)
        out = Path(tempfile.mkdtemp(prefix="cl_py_"))
        self.addCleanup(shutil.rmtree, out, True)
        return out, backends.emit_python(g, out, project.name)

    def test_translation_matches_native_program(self):
        out, summary = self.translate(ALGORITHMS)
        self.assertEqual(summary.translated, summary.total, summary.stubs)
        run = subprocess.run([sys.executable, str(summary.path)], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr)
        expected = (ALGORITHMS / "expected_output.txt").read_text(encoding="utf-8")
        self.assertEqual(run.stdout.replace("\r\n", "\n"), expected.replace("\r\n", "\n"))
        compiler = find_compiler()
        if compiler is not None:
            from cipherlint.toolchain import EXE, compile_cpp
            exe = out / f"native{EXE}"
            res = compile_cpp(compiler, sorted(ALGORITHMS.glob("*.cpp")), exe, include_dirs=[ALGORITHMS],
                              obj_dir=out / "obj")
            self.assertTrue(res.ok, res.output)
            native = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60)
            self.assertEqual(run.stdout.replace("\r\n", "\n"), native.stdout.replace("\r\n", "\n"))

    def test_unsupported_constructs_become_explained_stubs(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "proj"
            p.mkdir()
            (p / "s.cpp").write_text(
                "void swap(int* a, int* b) { int t = *a; *a = *b; *b = t; }\n"
                "int sum(const int* v, int n) { int s = 0; while (n-- > 0) s += *v++; return s; }\n"
                "int twice(int x) { return x * 2; }\n"
                "int main(void) { int x = 1, y = 2; swap(&x, &y); return twice(x) - 4; }\n")
            out, summary = self.translate(p)
            reasons = {s["function"]: s["reason"] for s in summary.stubs}
            self.assertIn("main", reasons)
            self.assertIn("address-of", reasons["main"])
            self.assertIn("sum", reasons)
            code = summary.path.read_text(encoding="utf-8")
            self.assertIn("def twice(x):", code)
            self.assertIn("raise NotImplementedError", code)

    def test_integer_semantics(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "proj"
            p.mkdir()
            (p / "m.cpp").write_text(
                '#include <cstdio>\nint main() {\n  int a = -7, b = 2;\n  double c = 7;\n'
                '  char ch = \'A\' + 2;\n  int t = 3.9;\n'
                '  printf("%d %d %.1f %c %d %d\\n", a / b, a % b, c / b, ch, t, (int)-2.7);\n'
                '  return 0;\n}\n')
            out, summary = self.translate(p)
            run = subprocess.run([sys.executable, str(summary.path)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.stdout.strip(), "-3 -1 3.5 C 3 -2", run.stderr)

    def test_cli_emits_both_backends(self):
        out = Path(tempfile.mkdtemp(prefix="cl_cli_"))
        self.addCleanup(shutil.rmtree, out, True)
        code, text, _ = run_cli(str(ALGORITHMS), "--mode", "optimize", "--emit", "python", "--out", str(out))
        self.assertEqual(code, 0)
        self.assertIn("INTERMEDIATE CODE", text)
        self.assertIn("17/17 functions translated", text)
        self.assertTrue((out / "tac" / "output.tac").exists())
        report = json.loads((out / "cipherlint_report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["python_translation"]["functions_translated"], 17)
        self.assertLess(report["intermediate_code"]["instructions_after"],
                        report["intermediate_code"]["instructions_before"])


if __name__ == "__main__":
    unittest.main()
