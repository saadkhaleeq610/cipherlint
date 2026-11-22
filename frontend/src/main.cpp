// CipherLint C++ front-end -- command-line driver and JSON bridge.
//
// Usage:
//   cipherlint_frontend [--tokens] [--pretty] [-o out.json] <file>
//   cipherlint_frontend [--tokens] --manifest <manifest.tsv>
//   cipherlint_frontend --print-tokens | --print-ast | --print-symbols <file>
//
// A manifest is a UTF-8 text file with one "<source path>\t<json path>" pair
// per line. Each file is processed in turn; one status line is printed per
// file: "OK\t<path>\t<tokens>\t<errors>" or "SKIP\t<path>\t<reason>".
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "ast.h"
#include "json.h"
#include "lexer.h"
#include "parser.h"
#include "semantic.h"

using namespace cl;

namespace {

const char* kVersion = "1.0.0";
const size_t kMaxFileSize = 4 * 1024 * 1024;

struct Options {
    bool tokens = false;
    bool pretty = false;
    std::string output;
    std::string manifest;
    std::string print;  // tokens | ast | symbols
    std::vector<std::string> files;
};

bool readFile(const std::string& path, std::string& out, std::string& error) {
    std::filesystem::path p = std::filesystem::u8path(path);
    std::error_code ec;
    auto size = std::filesystem::file_size(p, ec);
    if (ec) {
        error = "cannot read file";
        return false;
    }
    if (size > kMaxFileSize) {
        error = "file larger than 4 MiB";
        return false;
    }
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        error = "cannot open file";
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    // Heuristic binary check.
    size_t nul = 0;
    for (size_t i = 0; i < out.size() && i < 8192; ++i)
        if (out[i] == '\0') nul++;
    if (nul > 0) {
        error = "binary file";
        return false;
    }
    return true;
}

std::string fileType(const std::string& path) {
    std::string ext;
    size_t dot = path.rfind('.');
    if (dot != std::string::npos) ext = path.substr(dot);
    for (auto& c : ext) c = (char)std::tolower((unsigned char)c);
    if (ext == ".h" || ext == ".hpp" || ext == ".hh" || ext == ".hxx") return "header";
    return "source";
}

struct Analysis {
    std::string path;
    std::vector<Token> tokens;
    std::vector<Diagnostic> lexErrors;
    std::vector<Diagnostic> parseErrors;
    Node ast;
    Semantic* sema = nullptr;
    bool advanced = false;
};

void countNodes(const Node& n, int depth, int& nodes, int& stmts, int& maxDepth) {
    nodes++;
    if (depth > maxDepth) maxDepth = depth;
    static const char* stmtKinds[] = {"ExprStmt", "DeclStmt", "If", "While", "DoWhile", "For",
                                      "ForRange", "Switch", "Return", "Break", "Continue",
                                      "Goto", "Try"};
    for (const char* k : stmtKinds)
        if (n.kind == k) {
            stmts++;
            break;
        }
    for (const Node& c : n.kids) countNodes(c, depth + 1, nodes, stmts, maxDepth);
}

void writeNode(JsonWriter& w, const Node& n) {
    w.beginObject();
    w.field("kind", n.kind);
    if (!n.name.empty()) w.field("name", n.name);
    if (!n.type.empty()) w.field("type", n.type);
    if (!n.value.empty()) w.field("value", n.value);
    w.field("line", n.line);
    w.field("col", n.col);
    w.field("end_line", n.endLine);
    w.field("end_col", n.endCol);
    if (!n.attrs.empty()) {
        w.key("attrs");
        w.beginObject();
        for (auto& kv : n.attrs) w.field(kv.first, kv.second);
        w.endObject();
    }
    if (!n.kids.empty()) {
        w.key("children");
        w.beginArray();
        for (const Node& c : n.kids) writeNode(w, c);
        w.endArray();
    }
    w.endObject();
}

void collectTop(const Node& container, std::vector<const Node*>& out, const char* kind) {
    for (const Node& k : container.kids) {
        if (k.kind == kind) out.push_back(&k);
        if (k.kind == "Namespace") collectTop(k, out, kind);
    }
}

void collectRecords(const Node& container, std::vector<const Node*>& out) {
    for (const Node& k : container.kids) {
        if (k.kind == "Record") {
            out.push_back(&k);
            collectRecords(k, out);
        }
        if (k.kind == "Namespace") collectRecords(k, out);
    }
}

void collectFunctions(const Node& container, std::vector<const Node*>& out) {
    for (const Node& k : container.kids) {
        if (k.kind == "Function") out.push_back(&k);
        else if (k.kind == "Namespace" || k.kind == "Record") collectFunctions(k, out);
    }
}

void writeAnalysis(std::ostream& os, Analysis& a, bool withTokens, bool pretty) {
    JsonWriter w(os, pretty);
    w.beginObject();
    w.field("schema", "cipherlint-ir/1");
    w.field("frontend_version", kVersion);
    w.field("file", a.path);
    w.field("file_type", fileType(a.path));
    w.field("uses_advanced_cpp", a.advanced);
    w.field("token_count", (int)a.tokens.size() - 1);
    if (withTokens) {
        w.key("tokens");
        w.beginArray();
        for (const Token& t : a.tokens) {
            if (t.kind == TokKind::End) continue;
            w.beginArray();
            w.value(tokKindName(t.kind));
            w.value(t.text);
            w.value(t.line);
            w.value(t.col);
            w.endArray();
        }
        w.endArray();
    }

    // #include relationships
    w.key("includes");
    w.beginArray();
    for (const Node& k : a.ast.kids) {
        if (k.kind != "Include") continue;
        w.beginObject();
        w.field("path", k.value);
        w.field("system", k.has("system"));
        w.field("line", k.line);
        w.endObject();
    }
    w.endArray();

    w.key("macros");
    w.beginArray();
    for (const Node& k : a.ast.kids) {
        if (k.kind != "Macro") continue;
        w.beginObject();
        w.field("name", k.name);
        w.field("value", k.value);
        w.field("function_like", k.has("function_like"));
        if (k.has("params")) w.field("params", k.attr("params"));
        w.field("line", k.line);
        w.endObject();
    }
    w.endArray();

    std::vector<const Node*> fns;
    collectFunctions(a.ast, fns);
    w.key("functions");
    w.beginArray();
    for (const Node* f : fns) {
        w.beginObject();
        w.field("name", f->name);
        w.field("return_type", f->type);
        w.field("line", f->line);
        w.field("end_line", f->endLine);
        w.field("definition", f->has("definition"));
        w.field("static", f->has("static"));
        w.field("inline", f->has("inline"));
        w.field("method", f->has("method"));
        if (f->has("class")) w.field("class", f->attr("class"));
        w.field("variadic", f->has("variadic"));
        if (f->has("always_returns")) w.field("always_returns", f->attr("always_returns") == "1");
        w.key("params");
        w.beginArray();
        if (!f->kids.empty() && f->kids[0].kind == "Params") {
            for (const Node& p : f->kids[0].kids) {
                w.beginObject();
                w.field("name", p.name);
                w.field("type", p.type);
                w.field("pointer", p.has("pointer") ? std::stoi(p.attr("pointer")) : 0);
                w.field("reference", p.has("reference"));
                w.endObject();
            }
        }
        w.endArray();
        w.endObject();
    }
    w.endArray();

    std::vector<const Node*> globals;
    collectTop(a.ast, globals, "VarDecl");
    w.key("globals");
    w.beginArray();
    for (const Node* g : globals) {
        w.beginObject();
        w.field("name", g->name);
        w.field("type", g->type);
        w.field("line", g->line);
        w.field("pointer", g->has("pointer") ? std::stoi(g->attr("pointer")) : 0);
        w.field("array", g->has("array"));
        if (g->has("array_size")) w.field("array_size", g->attr("array_size"));
        w.field("extern", g->has("extern"));
        w.field("static", g->has("static"));
        w.field("const", g->has("const"));
        w.field("initialized", !g->kids.empty());
        w.endObject();
    }
    w.endArray();

    std::vector<const Node*> recs;
    collectRecords(a.ast, recs);
    w.key("records");
    w.beginArray();
    for (const Node* r : recs) {
        w.beginObject();
        w.field("name", r->name);
        w.field("kind", r->attr("kind"));
        w.field("line", r->line);
        w.field("forward", r->has("forward"));
        w.key("members");
        w.beginArray();
        for (const Node& m : r->kids) {
            if (m.kind == "VarDecl" || m.kind == "Function") w.value(m.name);
        }
        w.endArray();
        w.endObject();
    }
    w.endArray();

    const Semantic& s = *a.sema;
    w.key("symbols");
    w.beginArray();
    for (const Symbol& sym : s.symbols()) {
        w.beginObject();
        w.field("name", sym.name);
        w.field("kind", sym.kind);
        if (!sym.type.empty()) w.field("type", sym.type);
        w.field("scope", sym.scope);
        if (!sym.function.empty()) w.field("function", sym.function);
        w.field("line", sym.line);
        if (sym.pointer) w.field("pointer", sym.pointer);
        if (sym.isArray) {
            w.field("array", true);
            w.field("array_size", sym.arraySize);
        }
        if (sym.isReference) w.field("reference", true);
        if (sym.isExtern) w.field("extern", true);
        if (sym.isStatic) w.field("static", true);
        if (sym.isConst) w.field("const", true);
        if (sym.isMethod) w.field("method", true);
        if (sym.paramCount >= 0) w.field("param_count", sym.paramCount);
        w.field("definition", sym.isDefinition);
        w.field("initialized", sym.initialized);
        if (!sym.initLiteral.empty()) w.field("init_literal", sym.initLiteral);
        if (!sym.initValue.empty()) w.field("init_value", sym.initValue);
        w.field("uses", sym.uses);
        w.field("assigns", sym.assigns);
        if (sym.firstUse) w.field("first_use", sym.firstUse);
        w.endObject();
    }
    w.endArray();

    w.key("calls");
    w.beginArray();
    for (const CallSite& c : s.calls()) {
        w.beginObject();
        w.field("callee", c.callee);
        w.field("function", c.function);
        w.field("line", c.line);
        w.field("col", c.col);
        w.field("argc", c.argc);
        w.field("member", c.member);
        if (!c.object.empty()) w.field("object", c.object);
        w.field("resolved_in_file", c.resolved);
        w.endObject();
    }
    w.endArray();

    w.key("unresolved");
    w.beginArray();
    for (const Unresolved& u : s.unresolved()) {
        w.beginObject();
        w.field("name", u.name);
        w.field("function", u.function);
        w.field("line", u.line);
        w.field("col", u.col);
        w.field("call", u.isCall);
        w.field("in_method", u.inMethod);
        w.endObject();
    }
    w.endArray();

    w.key("uninitialized_uses");
    w.beginArray();
    for (const UninitUse& u : s.uninitialized()) {
        w.beginObject();
        w.field("name", u.name);
        w.field("function", u.function);
        w.field("line", u.line);
        w.field("col", u.col);
        w.field("decl_line", u.declLine);
        if (!u.callee.empty()) {
            w.field("arg_of", u.callee);
            w.field("arg_index", u.argIndex);
        }
        w.endObject();
    }
    w.endArray();

    w.key("errors");
    w.beginArray();
    for (const Diagnostic& d : a.lexErrors) {
        w.beginObject();
        w.field("phase", "lexer");
        w.field("line", d.line);
        w.field("col", d.col);
        w.field("message", d.message);
        w.endObject();
    }
    for (const Diagnostic& d : a.parseErrors) {
        w.beginObject();
        w.field("phase", "parser");
        w.field("line", d.line);
        w.field("col", d.col);
        w.field("message", d.message);
        w.endObject();
    }
    w.endArray();

    int nodes = 0, stmts = 0, maxDepth = 0;
    countNodes(a.ast, 0, nodes, stmts, maxDepth);
    w.key("ast_summary");
    w.beginObject();
    w.field("nodes", nodes);
    w.field("statements", stmts);
    w.field("functions", (int)fns.size());
    w.field("max_depth", maxDepth);
    w.endObject();

    w.key("ast");
    writeNode(w, a.ast);
    w.endObject();
    os << '\n';
}

bool analyse(const std::string& path, Analysis& a, Semantic*& sema, std::string& error) {
    std::string src;
    if (!readFile(path, src, error)) return false;
    a.path = path;
    Lexer lexer(src);
    a.tokens = lexer.tokenize();
    a.lexErrors = lexer.errors();
    Parser parser(a.tokens);
    a.ast = parser.parseTranslationUnit();
    a.parseErrors = parser.errors();
    a.advanced = parser.usesAdvancedCpp();
    sema = new Semantic(a.ast);
    sema->run();
    a.sema = sema;
    return true;
}

void printAst(const Node& n, int depth) {
    std::string pad(depth * 2, ' ');
    std::cout << pad << n.kind;
    if (!n.name.empty()) std::cout << " name=" << n.name;
    if (!n.type.empty()) std::cout << " type=\"" << n.type << "\"";
    if (!n.value.empty()) std::cout << " value=" << n.value.substr(0, 60);
    for (auto& kv : n.attrs) {
        if (kv.first == "paren_line" || kv.first == "paren_col") continue;
        std::cout << " " << kv.first << "=" << kv.second;
    }
    std::cout << "  @" << n.line << ":" << n.col << "\n";
    for (const Node& c : n.kids) printAst(c, depth + 1);
}

int runPrint(const Options& o) {
    if (o.files.size() != 1) {
        std::cerr << "error: --print-" << o.print << " needs exactly one file\n";
        return 2;
    }
    Analysis a;
    Semantic* sema = nullptr;
    std::string err;
    if (!analyse(o.files[0], a, sema, err)) {
        std::cerr << "error: " << o.files[0] << ": " << err << "\n";
        return 2;
    }
    if (o.print == "tokens") {
        for (const Token& t : a.tokens) {
            if (t.kind == TokKind::End) break;
            std::printf("%5d:%-4d %-8s %s\n", t.line, t.col, tokKindName(t.kind), t.text.c_str());
        }
        std::printf("%d tokens\n", (int)a.tokens.size() - 1);
    } else if (o.print == "ast") {
        printAst(a.ast, 0);
    } else {
        std::printf("%-24s %-14s %-22s %-8s %-6s %s\n", "NAME", "KIND", "TYPE", "SCOPE", "LINE",
                    "USES");
        for (const Symbol& s : sema->symbols()) {
            std::string type = s.type + std::string(s.pointer, '*') + (s.isArray ? "[" + s.arraySize + "]" : "");
            std::printf("%-24s %-14s %-22s %-8s %-6d %d\n", s.name.substr(0, 24).c_str(),
                        s.kind.c_str(), type.substr(0, 22).c_str(), s.scope.c_str(), s.line, s.uses);
        }
    }
    for (const Diagnostic& d : a.lexErrors)
        std::fprintf(stderr, "%s:%d:%d: lexical error: %s\n", a.path.c_str(), d.line, d.col, d.message.c_str());
    for (const Diagnostic& d : a.parseErrors)
        std::fprintf(stderr, "%s:%d:%d: syntax error: %s\n", a.path.c_str(), d.line, d.col, d.message.c_str());
    delete sema;
    return 0;
}

int runManifest(const Options& o) {
    std::ifstream in(std::filesystem::u8path(o.manifest), std::ios::binary);
    if (!in) {
        std::cerr << "error: cannot read manifest " << o.manifest << "\n";
        return 2;
    }
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        size_t tab = line.find('\t');
        if (tab == std::string::npos) continue;
        std::string src = line.substr(0, tab), dst = line.substr(tab + 1);
        Analysis a;
        Semantic* sema = nullptr;
        std::string err;
        try {
            if (!analyse(src, a, sema, err)) {
                std::cout << "SKIP\t" << src << "\t" << err << std::endl;
                continue;
            }
            std::ofstream out(std::filesystem::u8path(dst), std::ios::binary);
            if (!out) {
                std::cout << "SKIP\t" << src << "\tcannot write " << dst << std::endl;
                delete sema;
                continue;
            }
            writeAnalysis(out, a, o.tokens, o.pretty);
            std::cout << "OK\t" << src << "\t" << (a.tokens.size() - 1) << "\t"
                      << (a.lexErrors.size() + a.parseErrors.size()) << std::endl;
        } catch (const std::exception& e) {
            std::cout << "SKIP\t" << src << "\tinternal error: " << e.what() << std::endl;
        }
        delete sema;
    }
    return 0;
}

void usage() {
    std::cerr << "CipherLint front-end " << kVersion << "\n"
              << "usage: cipherlint_frontend [--tokens] [--pretty] [-o out.json] <file>\n"
              << "       cipherlint_frontend [--tokens] --manifest <manifest.tsv>\n"
              << "       cipherlint_frontend --print-tokens|--print-ast|--print-symbols <file>\n";
}

}  // namespace

int main(int argc, char** argv) {
    Options o;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--tokens") o.tokens = true;
        else if (a == "--pretty") o.pretty = true;
        else if (a == "-o" && i + 1 < argc) o.output = argv[++i];
        else if (a == "--manifest" && i + 1 < argc) o.manifest = argv[++i];
        else if (a == "--print-tokens") o.print = "tokens";
        else if (a == "--print-ast") o.print = "ast";
        else if (a == "--print-symbols") o.print = "symbols";
        else if (a == "--version") {
            std::cout << "cipherlint_frontend " << kVersion << "\n";
            return 0;
        } else if (a == "-h" || a == "--help") {
            usage();
            return 0;
        } else if (!a.empty() && a[0] == '-') {
            std::cerr << "error: unknown option " << a << "\n";
            usage();
            return 2;
        } else {
            o.files.push_back(a);
        }
    }
    if (!o.print.empty()) return runPrint(o);
    if (!o.manifest.empty()) return runManifest(o);
    if (o.files.size() != 1) {
        usage();
        return 2;
    }
    Analysis a;
    Semantic* sema = nullptr;
    std::string err;
    if (!analyse(o.files[0], a, sema, err)) {
        std::cerr << "error: " << o.files[0] << ": " << err << "\n";
        return 2;
    }
    if (o.output.empty()) {
        writeAnalysis(std::cout, a, o.tokens, o.pretty);
    } else {
        std::ofstream out(std::filesystem::u8path(o.output), std::ios::binary);
        writeAnalysis(out, a, o.tokens, o.pretty);
    }
    delete sema;
    return 0;
}
