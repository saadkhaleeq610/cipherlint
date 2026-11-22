// CipherLint C++ front-end -- recursive-descent parser implementation.
#include "parser.h"

#include <algorithm>
#include <cctype>
#include <unordered_set>

namespace cl {

namespace {

const std::unordered_set<std::string> kBuiltinType = {
    "void",    "char",     "short",    "int",     "long",    "float",   "double",  "signed",
    "unsigned", "bool",    "_Bool",    "wchar_t", "char8_t", "char16_t", "char32_t", "auto",
    "__int8",  "__int16",  "__int32",  "__int64", "__int128"};

const std::unordered_set<std::string> kSpecifier = {
    "static",   "extern",      "inline",  "virtual",    "explicit", "constexpr",
    "consteval", "constinit",  "mutable", "register",   "thread_local", "friend",
    "typedef",  "__inline",    "__inline__", "__forceinline", "_Noreturn", "__extension__",
    "_Thread_local", "__thread"};

const std::unordered_set<std::string> kCv = {"const", "volatile", "restrict", "__restrict",
                                             "__restrict__"};

const std::unordered_set<std::string> kCallConv = {
    "__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall", "WINAPI",
    "APIENTRY", "CALLBACK", "WINAPIV",    "PASCAL",     "__clrcall"};

const std::unordered_set<std::string> kKnownTypeIdents = {
    "size_t",   "ssize_t",  "ptrdiff_t", "intptr_t", "uintptr_t", "int8_t",   "int16_t",
    "int32_t",  "int64_t",  "uint8_t",   "uint16_t", "uint32_t",  "uint64_t", "FILE",
    "DIR",      "va_list",  "time_t",    "clock_t",  "pid_t",     "off_t",    "mode_t",
    "wint_t",   "string",   "wstring",   "BOOL",     "DWORD",     "WORD",     "BYTE",
    "UINT",     "HANDLE",   "LPSTR",     "LPCSTR",   "LPWSTR",    "LPCWSTR",  "HWND",
    "SOCKET",   "jmp_buf",  "fpos_t",    "pthread_t", "vector",   "map",      "set",
    "unordered_map", "unordered_set", "list", "deque", "pair", "tuple", "array",
    "unique_ptr", "shared_ptr", "weak_ptr", "optional", "string_view", "ifstream",
    "ofstream", "fstream", "stringstream", "istringstream", "ostringstream", "mutex",
    "thread",   "function", "byte", "nullptr_t", "max_align_t"};

bool isAssignOp(const std::string& s) {
    return s == "=" || s == "+=" || s == "-=" || s == "*=" || s == "/=" || s == "%=" ||
           s == "<<=" || s == ">>=" || s == "&=" || s == "|=" || s == "^=";
}

int binaryPrecedence(const std::string& s) {
    if (s == "||") return 1;
    if (s == "&&") return 2;
    if (s == "|") return 3;
    if (s == "^") return 4;
    if (s == "&") return 5;
    if (s == "==" || s == "!=") return 6;
    if (s == "<" || s == ">" || s == "<=" || s == ">=" || s == "<=>") return 7;
    if (s == "<<" || s == ">>") return 8;
    if (s == "+" || s == "-") return 9;
    if (s == "*" || s == "/" || s == "%") return 10;
    if (s == ".*" || s == "->*") return 11;
    return -1;
}

bool allCaps(const std::string& s) {
    bool letter = false;
    for (char c : s) {
        if (std::islower((unsigned char)c)) return false;
        if (std::isupper((unsigned char)c)) letter = true;
    }
    return letter && s.size() > 1;
}

std::string stripTemplateArgs(const std::string& s) {
    std::string out;
    int depth = 0;
    for (char c : s) {
        if (c == '<') depth++;
        else if (c == '>') depth = std::max(0, depth - 1);
        else if (depth == 0) out += c;
    }
    return out;
}

std::vector<std::string> splitQualified(const std::string& name) {
    std::vector<std::string> parts;
    std::string plain = stripTemplateArgs(name);
    size_t start = 0;
    while (true) {
        size_t p = plain.find("::", start);
        std::string part = plain.substr(start, p == std::string::npos ? std::string::npos : p - start);
        if (!part.empty()) parts.push_back(part);
        if (p == std::string::npos) break;
        start = p + 2;
    }
    return parts;
}

std::string baseName(const std::string& name) {
    auto parts = splitQualified(name);
    return parts.empty() ? name : parts.back();
}

std::string qualifierOf(const std::string& name) {
    std::string plain = stripTemplateArgs(name);
    size_t p = plain.rfind("::");
    if (p == std::string::npos || p == 0) return "";
    return plain.substr(0, p);
}

bool isCtorLikeName(const std::string& qn) {
    auto parts = splitQualified(qn);
    if (parts.size() < 2) return false;
    const std::string& last = parts.back();
    const std::string& prev = parts[parts.size() - 2];
    return last == prev || (!last.empty() && last[0] == '~') || last.rfind("operator", 0) == 0;
}

std::string directiveWord(const std::string& text, std::string* rest) {
    size_t i = 0;
    while (i < text.size() && (text[i] == '#' || text[i] == ' ' || text[i] == '\t')) ++i;
    size_t s = i;
    while (i < text.size() && (std::isalnum((unsigned char)text[i]) || text[i] == '_')) ++i;
    std::string word = text.substr(s, i - s);
    if (rest) {
        while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
        *rest = text.substr(i);
    }
    return word;
}

}  // namespace

// ---------------------------------------------------------------------------
// construction and token helpers
// ---------------------------------------------------------------------------

Parser::DepthGuard::DepthGuard(Parser& parser) : p(parser) {
    if (++p.depth_ > 220) {
        --p.depth_;
        p.fail("construct nested too deeply");
    }
}

Parser::Parser(const std::vector<Token>& tokens) {
    int skipDepth = 0;  // > 0 while inside an "#if 0" region
    for (const Token& t : tokens) {
        if (t.kind == TokKind::End) {
            code_.push_back(t);
            continue;
        }
        if (t.kind == TokKind::Preproc) {
            std::string rest;
            std::string word = directiveWord(t.text, &rest);
            if (skipDepth > 0) {
                if (word == "if" || word == "ifdef" || word == "ifndef") skipDepth++;
                else if (word == "endif") skipDepth--;
                else if ((word == "else" || word == "elif") && skipDepth == 1) skipDepth = 0;
                continue;
            }
            if (word == "if" && (rest == "0" || rest == "(0)")) skipDepth = 1;
            if (word == "define") {
                size_t i = 0;
                while (i < rest.size() && (std::isalnum((unsigned char)rest[i]) || rest[i] == '_')) ++i;
                if (i > 0) macroNames_.insert(rest.substr(0, i));
            }
            directives_.push_back(t);
            continue;
        }
        if (skipDepth > 0) continue;
        code_.push_back(t);
    }
    if (code_.empty() || code_.back().kind != TokKind::End) {
        Token end;
        end.kind = TokKind::End;
        code_.push_back(end);
    }
}

const Token& Parser::at(size_t k) const {
    size_t i = p_ + k;
    if (i >= code_.size()) i = code_.size() - 1;
    return code_[i];
}

static bool tokenIs(const Token& t, const char* s) {
    return t.kind != TokKind::String && t.kind != TokKind::Char && t.kind != TokKind::End &&
           t.text == s;
}

bool Parser::is(const char* s) const { return tokenIs(cur(), s); }
bool Parser::isAt(size_t k, const char* s) const { return tokenIs(at(k), s); }

bool Parser::accept(const char* s) {
    if (is(s)) {
        advance();
        return true;
    }
    return false;
}

void Parser::fail(const std::string& message) {
    const Token& t = cur();
    std::string msg = message;
    if (t.kind == TokKind::End) msg += " (reached end of file)";
    else msg += " before '" + t.text.substr(0, 40) + "'";
    throw ParseError{msg, t.line, t.col};
}

void Parser::expect(const char* s, const char* context) {
    if (accept(s)) return;
    std::string msg = std::string("expected '") + s + "'";
    if (context) msg += std::string(" ") + context;
    if (std::string(s) == ";" && p_ > 0) {
        // Report a missing semicolon at the end of the previous token, like gcc does.
        const Token& prev = code_[p_ - 1];
        std::string m = msg + " (missing after '" + prev.text.substr(0, 40) + "'";
        if (!atEnd()) m += ", before '" + cur().text.substr(0, 40) + "'";
        m += ")";
        throw ParseError{m, prev.endLine, prev.endCol};
    }
    fail(msg);
}

void Parser::begin(Node& n) const {
    n.line = cur().line;
    n.col = cur().col;
}

void Parser::finish(Node& n) const {
    if (p_ == 0) return;
    const Token& last = code_[p_ - 1];
    n.endLine = last.endLine;
    n.endCol = last.endCol;
    if (n.line == 0) {
        n.line = last.line;
        n.col = last.col;
    }
}

std::string Parser::textRange(size_t from, size_t to) const {
    std::string s;
    for (size_t i = from; i < to && i < code_.size(); ++i) {
        if (i > from && code_[i].spaceBefore) s += ' ';
        s += code_[i].text;
    }
    return s;
}

size_t Parser::findMatching(size_t openIndex) const {
    const std::string& open = code_[openIndex].text;
    std::string close = open == "(" ? ")" : open == "[" ? "]" : "}";
    int depth = 0;
    for (size_t i = openIndex; i < code_.size(); ++i) {
        const Token& t = code_[i];
        if (t.kind == TokKind::End) return std::string::npos;
        if (tokenIs(t, open.c_str())) depth++;
        else if (tokenIs(t, close.c_str())) {
            if (--depth == 0) return i;
        }
    }
    return std::string::npos;
}

void Parser::skipBalanced(const char* open, const char* close) {
    if (!is(open)) fail(std::string("expected '") + open + "'");
    int depth = 0;
    while (!atEnd()) {
        if (is(open)) depth++;
        else if (is(close)) {
            depth--;
            if (depth == 0) {
                advance();
                return;
            }
        }
        advance();
    }
    fail(std::string("unbalanced '") + open + "'");
}

bool Parser::skipAttributes() {
    if (is("[") && isAt(1, "[")) {
        skipBalanced("[", "]");
        return true;
    }
    if (isIdent() || cur().kind == TokKind::Keyword) {
        const std::string& w = cur().text;
        if ((w == "__attribute__" || w == "__declspec" || w == "alignas" || w == "_Alignas" ||
             w == "__asm__" || w == "__asm") &&
            isAt(1, "(")) {
            advance();
            skipBalanced("(", ")");
            return true;
        }
    }
    return false;
}

bool Parser::isKnownType(const std::string& name) const {
    std::string b = baseName(name);
    if (typeNames_.count(name) || typeNames_.count(b) || kKnownTypeIdents.count(b)) return true;
    if (name.rfind("std::", 0) == 0) return true;
    if (b.size() > 2 && b.compare(b.size() - 2, 2, "_t") == 0) return true;  // foo_t
    return false;
}

// ---------------------------------------------------------------------------
// translation unit / external declarations
// ---------------------------------------------------------------------------

Node Parser::parseTranslationUnit() {
    Node tu("TranslationUnit");
    tu.line = 1;
    tu.col = 1;
    for (const Token& d : directives_) tu.kids.push_back(parseDirective(d));
    while (!atEnd()) parseExternal(tu.kids, Ctx::Global);
    std::stable_sort(tu.kids.begin(), tu.kids.end(),
                     [](const Node& a, const Node& b) { return a.line < b.line; });
    finish(tu);
    return tu;
}

void Parser::parseExternal(std::vector<Node>& out, Ctx ctx) {
    size_t start = p_;
    try {
        parseExternalInner(out, ctx);
    } catch (const ParseError& e) {
        errors_.push_back({e.line, e.col, e.message});
        Node err("Error");
        err.value = e.message;
        err.line = e.line;
        err.col = e.col;
        recover(start);
        finish(err);
        out.push_back(std::move(err));
    }
    if (p_ == start && !atEnd() && !is("}")) advance();  // guarantee progress
}

// Panic-mode recovery: skip to the end of the current declaration/statement.
void Parser::recover(size_t start) {
    p_ = start;
    int depth = 0;  // brace depth
    int paren = 0;
    bool moved = false;
    while (!atEnd()) {
        if (is("{")) depth++;
        else if (is("}")) {
            if (depth == 0) {
                if (!moved) advance();
                return;  // leave the closing brace of the enclosing scope
            }
            depth--;
            if (depth == 0 && paren == 0) {
                advance();
                accept(";");
                return;
            }
        } else if (is("(")) paren++;
        else if (is(")")) paren = std::max(0, paren - 1);
        else if (is(";") && depth == 0) {
            advance();
            return;
        }
        advance();
        moved = true;
    }
}

Node Parser::parseDirective(const Token& tok) {
    std::string rest;
    std::string word = directiveWord(tok.text, &rest);
    Node n;
    n.line = tok.line;
    n.col = tok.col;
    n.endLine = tok.endLine;
    n.endCol = tok.endCol;
    if (word == "include" || word == "include_next" || word == "import") {
        n.kind = "Include";
        if (!rest.empty() && (rest[0] == '<' || rest[0] == '"')) {
            char close = rest[0] == '<' ? '>' : '"';
            size_t e = rest.find(close, 1);
            n.value = rest.substr(1, e == std::string::npos ? std::string::npos : e - 1);
            if (rest[0] == '<') n.flag("system");
        } else {
            n.value = rest;
            n.flag("computed");
        }
        return n;
    }
    if (word == "define") {
        n.kind = "Macro";
        size_t i = 0;
        while (i < rest.size() && (std::isalnum((unsigned char)rest[i]) || rest[i] == '_')) ++i;
        n.name = rest.substr(0, i);
        if (i < rest.size() && rest[i] == '(') {
            size_t e = rest.find(')', i);
            n.set("params", rest.substr(i + 1, e == std::string::npos ? std::string::npos : e - i - 1));
            n.flag("function_like");
            i = e == std::string::npos ? rest.size() : e + 1;
        }
        while (i < rest.size() && (rest[i] == ' ' || rest[i] == '\t')) ++i;
        n.value = rest.substr(std::min(i, rest.size()));
        return n;
    }
    n.kind = "Directive";
    n.name = word;
    n.value = rest;
    return n;
}

void Parser::parseExternalInner(std::vector<Node>& out, Ctx ctx) {
    if (accept(";")) return;
    if (skipAttributes()) return;
    if (ctx == Ctx::Member && (is("public") || is("private") || is("protected"))) {
        advance();
        while (isIdent()) advance();  // Qt "public slots:"
        expect(":", "after access specifier");
        return;
    }
    if (is("inline") && isAt(1, "namespace")) advance();
    if (is("namespace")) {
        parseNamespace(out);
        return;
    }
    if (is("extern") && at(1).kind == TokKind::String) {
        advance();
        advance();
        if (accept("{")) {
            while (!is("}") && !atEnd()) parseExternal(out, ctx);
            expect("}", "to close extern block");
        } else {
            parseExternal(out, ctx);
        }
        return;
    }
    if (is("using")) {
        parseUsing(out);
        return;
    }
    if (is("template")) {
        advanced_ = true;
        advance();
        if (is("<")) parseTemplateHeader();
        return;  // the templated declaration is parsed by the next iteration
    }
    if (is("static_assert") || is("_Static_assert")) {
        advance();
        skipBalanced("(", ")");
        accept(";");
        return;
    }
    if (is("asm") || is("__asm") || is("__asm__")) {
        advance();
        while (isIdent() || is("volatile")) advance();
        if (is("(")) skipBalanced("(", ")");
        else if (is("{")) skipBalanced("{", "}");
        accept(";");
        return;
    }
    if (tryMacroInvocation(out)) return;
    parseDeclaration(out, ctx);
}

void Parser::parseNamespace(std::vector<Node>& out) {
    advanced_ = true;
    Node ns("Namespace");
    begin(ns);
    advance();  // namespace
    while (skipAttributes()) {
    }
    if (isIdent()) ns.name = parseQualifiedName(true);
    if (accept("=")) {  // namespace alias
        while (!atEnd() && !is(";")) advance();
        expect(";");
        return;
    }
    expect("{", "to open namespace");
    while (!is("}") && !atEnd()) parseExternal(ns.kids, Ctx::Global);
    expect("}", "to close namespace");
    finish(ns);
    out.push_back(std::move(ns));
}

void Parser::parseUsing(std::vector<Node>& out) {
    Node u("Using");
    begin(u);
    advance();  // using
    size_t a = p_;
    if (isIdent() && isAt(1, "=")) {
        u.name = cur().text;
        typeNames_.insert(u.name);
        advance();
        advance();
        a = p_;
    }
    while (!atEnd() && !is(";")) {
        if (is("(")) skipBalanced("(", ")");
        else advance();
    }
    u.value = textRange(a, p_);
    expect(";", "after using-declaration");
    finish(u);
    out.push_back(std::move(u));
}

void Parser::parseTemplateHeader() {
    // cur is "<"; collect the parameter names (T, N, ...) for the semantic pass.
    std::vector<std::string> names;
    int depth = 0;
    std::string lastIdent;
    bool sawEquals = false;
    while (!atEnd()) {
        const Token& t = cur();
        if (t.kind != TokKind::String && t.kind != TokKind::Char) {
            if (t.text == "<") depth++;
            else if (t.text == ">" || t.text == ">>") {
                depth -= (t.text == ">>") ? 2 : 1;
                if (depth <= 0) {
                    if (!lastIdent.empty()) names.push_back(lastIdent);
                    advance();
                    break;
                }
            } else if (t.text == "(") {
                skipBalanced("(", ")");
                continue;
            } else if (t.text == "," && depth == 1) {
                if (!lastIdent.empty()) names.push_back(lastIdent);
                lastIdent.clear();
                sawEquals = false;
            } else if (t.text == "=" && depth == 1) {
                sawEquals = true;
            } else if (t.kind == TokKind::Identifier && depth == 1 && !sawEquals) {
                lastIdent = t.text;
            }
        }
        advance();
    }
    std::string joined;
    for (auto& n : names) {
        if (!joined.empty()) joined += ",";
        joined += n;
        typeNames_.insert(n);
    }
    templateParams_ = joined;
}

bool Parser::tryMacroInvocation(std::vector<Node>& out) {
    if (!isIdent() || !allCaps(cur().text)) return false;
    if (kCallConv.count(cur().text)) return false;
    const Token& name = cur();
    if (isAt(1, "(")) {
        size_t close = findMatching(p_ + 1);
        if (close == std::string::npos) return false;
        const Token& next = code_[close + 1 < code_.size() ? close + 1 : close];
        bool semicolon = tokenIs(next, ";");
        bool newLine = next.line > code_[close].line;
        static const std::unordered_set<std::string> continuation = {
            "{", ":", "const", "->", "noexcept", "override", "final", "=", "throw", "try",
            "__attribute__", ";"};
        if (tokenIs(next, "{") && (at(2).kind == TokKind::String || macroNames_.count(name.text))) {
            // Function-defining macro such as TEST_CASE("name", "[tag]") { ... }:
            // analyse the body as an ordinary function definition.
            Node fn("Function");
            fn.name = name.text;
            fn.type = "void";
            begin(fn);
            fn.flag("macro_defined");
            fn.set("macro_args", textRange(p_ + 2, close));
            p_ = close + 1;
            Node params("Params");
            params.line = fn.line;
            params.col = fn.col;
            fn.set("param_count", "0");
            fn.kids.push_back(std::move(params));
            fn.kids.push_back(parseBlock());
            fn.flag("definition");
            finish(fn);
            out.push_back(std::move(fn));
            return true;
        }
        if (!semicolon && !(newLine && (next.kind == TokKind::End || !continuation.count(next.text))))
            return false;
        Node mc("MacroCall");
        mc.name = name.text;
        begin(mc);
        mc.value = textRange(p_ + 2, close);
        p_ = close + 1;
        if (semicolon) advance();
        finish(mc);
        out.push_back(std::move(mc));
        return true;
    }
    const Token& next = at(1);
    if (next.kind != TokKind::End && next.line > name.line) {
        static const std::unordered_set<std::string> stop = {";", "::", "*", "&", "(", "<",
                                                             ",", "=", "{", "["};
        bool nextIsMacroLike = next.kind == TokKind::Identifier &&
                               (allCaps(next.text) || macroNames_.count(name.text));
        if (!stop.count(next.text) && (next.kind != TokKind::Identifier || nextIsMacroLike)) {
            Node mc("MacroCall");
            mc.name = name.text;
            begin(mc);
            advance();
            finish(mc);
            out.push_back(std::move(mc));
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// declarations
// ---------------------------------------------------------------------------

Parser::DeclSpec Parser::parseDeclSpecifiers(std::vector<Node>* out, Ctx ctx) {
    DeclSpec s;
    auto append = [&](const std::string& w) {
        if (!s.type.empty()) s.type += ' ';
        s.type += w;
    };
    while (!atEnd()) {
        if (skipAttributes()) continue;
        const Token& c = cur();
        if (c.kind == TokKind::String || c.kind == TokKind::Char) break;
        const std::string w = c.text;
        if (kSpecifier.count(w)) {
            if (w == "static") s.isStatic = true;
            else if (w == "extern") s.isExtern = true;
            else if (w == "inline" || w == "__inline" || w == "__forceinline" || w == "__inline__")
                s.isInline = true;
            else if (w == "virtual") s.isVirtual = true;
            else if (w == "constexpr" || w == "consteval" || w == "constinit") {
                s.isConstexpr = true;
                s.isConst = true;
            } else if (w == "typedef") s.isTypedef = true;
            else if (w == "friend") s.isFriend = true;
            else if (w == "explicit") s.isExplicit = true;
            advance();
            if (w == "explicit" && is("(")) skipBalanced("(", ")");
            continue;
        }
        if (kCv.count(w)) {
            if (w == "const") s.isConst = true;
            if (w == "const" || w == "volatile") append(w);
            advance();
            continue;
        }
        if (kBuiltinType.count(w)) {
            append(w);
            s.ok = true;
            advance();
            continue;
        }
        if (w == "struct" || w == "class" || w == "union" || w == "enum") {
            if (s.ok) break;
            append(parseElaboratedType(out, s));
            s.ok = true;
            continue;
        }
        if (w == "typename") {
            advance();
            continue;
        }
        if (w == "decltype" || w == "__typeof__" || w == "typeof" || w == "__typeof") {
            size_t a = p_;
            advance();
            skipBalanced("(", ")");
            append(textRange(a, p_));
            s.ok = true;
            continue;
        }
        if ((c.kind == TokKind::Identifier || w == "::") && !s.ok) {
            if (kCallConv.count(w)) break;
            // Specifier-like macro before the real type: "EXPORT_API int f()",
            // "LIB_CONST std::string NAME(...)".
            if (allCaps(w) && !isKnownType(w)) {
                const Token& n1 = at(1);
                const Token& n2 = at(2);
                bool typeKw = n1.kind == TokKind::Keyword &&
                              (kBuiltinType.count(n1.text) || kCv.count(n1.text) ||
                               kSpecifier.count(n1.text) || n1.text == "struct" ||
                               n1.text == "class" || n1.text == "enum" || n1.text == "union");
                bool typeThenName = n1.kind == TokKind::Identifier &&
                                    (n2.kind == TokKind::Identifier || tokenIs(n2, "::") ||
                                     tokenIs(n2, "<") || tokenIs(n2, "*") || tokenIs(n2, "&"));
                if (typeKw || typeThenName) {
                    advance();
                    continue;
                }
            }
            if (ctx == Ctx::Member && !classStack_.empty() && w == classStack_.back() &&
                isAt(1, "("))
                break;  // constructor
            int line = c.line, col = c.col;
            std::string qn = parseQualifiedName(true);
            if (is("(") && isCtorLikeName(qn)) {
                s.ctorName = qn;
                s.ctorLine = line;
                s.ctorCol = col;
                s.ok = true;
                break;
            }
            append(qn);
            s.ok = true;
            continue;
        }
        break;
    }
    return s;
}

std::string Parser::parseElaboratedType(std::vector<Node>* out, DeclSpec& spec) {
    int line = cur().line, col = cur().col;
    std::string kw = cur().text;
    advance();
    if (kw == "enum" && (is("class") || is("struct"))) advance();
    while (skipAttributes()) {
    }
    std::string name;
    if (isIdent() || is("::")) name = parseQualifiedName(true);
    // "class DLL_EXPORT Foo" / "struct Foo final"
    while (isIdent()) {
        if (cur().text == "final" || cur().text == "sealed") {
            advance();
            continue;
        }
        if (allCaps(name) && (isAt(1, "{") || isAt(1, ":") || isAt(1, ";") || isIdentAt(1))) {
            name = parseQualifiedName(true);
            continue;
        }
        break;
    }
    if (kw == "enum" && is(":")) {  // underlying type
        advance();
        while (!atEnd() && !is("{") && !is(";")) advance();
    }
    bool def = is("{") || (kw != "enum" && is(":"));
    if (def) {
        Node rec = kw == "enum" ? parseEnumBody(name, line, col) : parseRecordBody(kw, name, line, col);
        if (out) out->push_back(std::move(rec));
        spec.hasRecordDef = true;
    }
    if (!name.empty()) typeNames_.insert(baseName(name));
    return kw + " " + (name.empty() ? std::string("<anonymous>") : name);
}

Node Parser::parseRecordBody(const std::string& keyword, const std::string& name, int line, int col) {
    Node rec("Record");
    rec.name = name;
    rec.line = line;
    rec.col = col;
    rec.set("kind", keyword);
    if (keyword == "class") advanced_ = true;
    if (accept(":")) {
        advanced_ = true;
        size_t a = p_;
        while (!atEnd() && !is("{")) advance();
        rec.set("bases", textRange(a, p_));
    }
    expect("{", "to open record body");
    classStack_.push_back(baseName(name.empty() ? std::string("<anonymous>") : name));
    while (!is("}") && !atEnd()) parseExternal(rec.kids, Ctx::Member);
    classStack_.pop_back();
    expect("}", "to close record body");
    finish(rec);
    return rec;
}

Node Parser::parseEnumBody(const std::string& name, int line, int col) {
    Node e("Enum");
    e.name = name;
    e.line = line;
    e.col = col;
    expect("{", "to open enum body");
    while (!is("}") && !atEnd()) {
        Node en("Enumerator");
        begin(en);
        if (!isIdent()) fail("expected enumerator name");
        en.name = cur().text;
        advance();
        while (skipAttributes()) {
        }
        if (accept("=")) {
            size_t a = p_;
            parseConditional();
            en.value = textRange(a, p_);
        }
        finish(en);
        e.kids.push_back(std::move(en));
        if (!accept(",")) break;
    }
    expect("}", "to close enum body");
    finish(e);
    return e;
}

std::string Parser::parseQualifiedName(bool typeContext) {
    std::string s;
    if (is("::")) {
        s = "::";
        advance();
    }
    while (true) {
        if (is("~")) {
            advance();
            if (!isIdent()) fail("expected class name after '~'");
            s += "~" + cur().text;
            advance();
        } else if (is("operator")) {
            s += parseOperatorName();
            break;
        } else if (is("template")) {
            advance();
            continue;
        } else if (isIdent()) {
            s += cur().text;
            advance();
            if (is("<")) {
                std::string targs;
                if (tryTemplateArgs(typeContext, targs)) s += targs;
            }
        } else {
            fail("expected identifier");
        }
        if (is("::") && (isIdentAt(1) || isAt(1, "~") || isAt(1, "operator") || isAt(1, "template"))) {
            s += "::";
            advance();
            continue;
        }
        break;
    }
    return s;
}

std::string Parser::parseOperatorName() {
    advance();  // operator
    std::string s = "operator";
    if (is("(") && isAt(1, ")")) {
        advance();
        advance();
        return s + "()";
    }
    if (is("[") && isAt(1, "]")) {
        advance();
        advance();
        return s + "[]";
    }
    if (is("new") || is("delete")) {
        s += " " + cur().text;
        advance();
        if (is("[") && isAt(1, "]")) {
            advance();
            advance();
            s += "[]";
        }
        return s;
    }
    if (cur().kind == TokKind::String) {
        advance();
        s += "\"\"";
        if (isIdent()) {
            s += cur().text;
            advance();
        }
        return s;
    }
    if (cur().kind == TokKind::Operator || is(",")) {
        s += cur().text;
        advance();
        return s;
    }
    // conversion operator: operator bool(), operator const char*() ...
    std::string ty;
    while (!atEnd() && !is("(")) {
        if (!ty.empty()) ty += ' ';
        ty += cur().text;
        advance();
    }
    return s + " " + ty;
}

bool Parser::tryTemplateArgs(bool typeContext, std::string& out) {
    // cur is "<"
    int depth = 0, paren = 0;
    size_t i = p_;
    for (; i < code_.size(); ++i) {
        const Token& t = code_[i];
        if (t.kind == TokKind::End) return false;
        if (t.kind == TokKind::String || t.kind == TokKind::Char) continue;
        const std::string& x = t.text;
        if (x == "(" || x == "[") paren++;
        else if (x == ")" || x == "]") {
            if (paren == 0) return false;
            paren--;
        } else if (x == ";" || x == "{" || x == "}") {
            return false;
        } else if (paren == 0) {
            if (x == "<") depth++;
            else if (x == ">") {
                if (--depth == 0) {
                    ++i;
                    break;
                }
            } else if (x == ">>") {
                depth -= 2;
                if (depth <= 0) {
                    ++i;
                    break;
                }
            } else if (!typeContext &&
                       (x == "&&" || x == "||" || x == "?" || isAssignOp(x) || x == "==" ||
                        x == "!=" || x == "<=" || x == ">=" || x == "!")) {
                return false;
            }
        }
    }
    if (i >= code_.size()) return false;
    if (!typeContext) {
        const Token& nx = code_[i];
        if (!(tokenIs(nx, "(") || tokenIs(nx, "{") || tokenIs(nx, "::"))) return false;
    }
    out = textRange(p_, i);
    p_ = i;
    advanced_ = true;
    return true;
}

Parser::Declarator Parser::parseDeclarator(Ctx ctx, bool abstractOk) {
    Declarator d;
    d.line = cur().line;
    d.col = cur().col;
    while (true) {
        if (skipAttributes()) continue;
        if (is("*")) {
            d.pointer++;
            d.ptrSuffix += "*";
            advance();
            while (kCv.count(cur().text)) advance();
            continue;
        }
        if (is("&") || is("&&")) {
            d.reference = true;
            d.ptrSuffix += cur().text;
            advance();
            continue;
        }
        if (is("^")) {
            advance();
            continue;
        }
        if (is("...")) {
            advance();
            continue;
        }
        if (isIdent() && kCallConv.count(cur().text)) {
            advance();
            continue;
        }
        break;
    }
    // Function pointer / pointer-to-array: ( * name ) ( params )
    if (is("(") && (isAt(1, "*") || isAt(1, "&") || isAt(1, "^") ||
                    (isIdentAt(1) && kCallConv.count(at(1).text)) ||
                    (isIdentAt(1) && isAt(2, "::") ))) {
        advance();
        while (!atEnd() && !is(")")) {
            if (isIdent() && !kCallConv.count(cur().text) && !isAt(1, "::")) {
                d.name = cur().text;
                d.line = cur().line;
                d.col = cur().col;
                advance();
            } else if (is("[")) {
                skipBalanced("[", "]");
            } else if (is("(")) {
                skipBalanced("(", ")");
            } else {
                advance();
            }
        }
        expect(")", "in function pointer declarator");
        d.funcPtr = true;
        d.pointer++;
        d.ptrSuffix += "(*)";
        if (is("(")) {
            Node ignored("Params");
            bool v = false;
            parseParams(ignored, v);
        }
        while (is("[")) skipBalanced("[", "]");
        return d;
    }
    // Structured binding: auto [a, b] = ...
    if (is("[") && !isAt(1, "[") && ctx != Ctx::Param) {
        advanced_ = true;
        advance();
        while (isIdent()) {
            d.bindings.push_back(cur().text);
            advance();
            if (!accept(",")) break;
        }
        expect("]", "after structured binding");
        if (!d.bindings.empty()) d.name = d.bindings[0];
        return d;
    }
    if (isIdent() || is("::") || is("~") || is("operator")) {
        // export / calling-convention macro before the name: "MYLIB_API foo"
        while (isIdent() && isIdentAt(1) && allCaps(cur().text)) advance();
        d.line = cur().line;
        d.col = cur().col;
        d.name = parseQualifiedName(false);
    } else if (!abstractOk) {
        fail("expected identifier in declaration");
    }
    while (skipAttributes()) {
    }
    if (is("(") && looksLikeParams(ctx)) {
        parseParams(d.params, d.variadic);
        d.isFunction = true;
    }
    bool firstDim = true;
    while (is("[")) {
        d.isArray = true;
        advance();
        size_t a = p_;
        int depth = 0;
        while (!atEnd() && !(is("]") && depth == 0)) {
            if (is("[")) depth++;
            if (is("]")) depth--;
            advance();
        }
        std::string sz = textRange(a, p_);
        expect("]", "to close array dimension");
        if (firstDim) d.arraySize = sz;
        d.arrayDims += (firstDim ? "" : ";") + sz;
        firstDim = false;
    }
    return d;
}

bool Parser::looksLikeParams(Ctx ctx) const {
    // cur is "("
    const Token& n = at(1);
    if (n.kind == TokKind::Integer || n.kind == TokKind::Float || n.kind == TokKind::String ||
        n.kind == TokKind::Char)
        return false;
    if (ctx == Ctx::Global || ctx == Ctx::Member || ctx == Ctx::Param) {
        if (tokenIs(n, "-") || tokenIs(n, "!") || tokenIs(n, "{") || tokenIs(n, "&") ||
            tokenIs(n, "true") || tokenIs(n, "false") || tokenIs(n, "nullptr"))
            return false;
        if (n.kind == TokKind::Identifier && !isKnownType(n.text)) {
            // Global "Foo bar(x);" with unknown x followed by ')' or an operator: object.
            const Token& n2 = at(2);
            if (tokenIs(n2, ")") || tokenIs(n2, ",") || tokenIs(n2, "+") || tokenIs(n2, ".") ||
                tokenIs(n2, "->") || tokenIs(n2, "(")) {
                // could still be a parameter type list "f(Foo)" -> treat as params when
                // the identifier is capitalised (type-like)
                return std::isupper((unsigned char)n.text[0]) != 0 && !tokenIs(n2, ".") &&
                       !tokenIs(n2, "->") && !tokenIs(n2, "(") && !tokenIs(n2, "+");
            }
        }
        return true;
    }
    // Local context: "Foo x(...)" is a constructor call unless it clearly lists types.
    if (tokenIs(n, ")")) return true;
    if (n.kind == TokKind::Keyword) {
        return kBuiltinType.count(n.text) || kCv.count(n.text) || n.text == "struct" ||
               n.text == "class" || n.text == "enum" || n.text == "union" || n.text == "typename";
    }
    if (tokenIs(n, "...")) return true;
    if (n.kind == TokKind::Identifier) {
        const Token& n2 = at(2);
        if (isKnownType(n.text) && (n2.kind == TokKind::Identifier || tokenIs(n2, "*") ||
                                    tokenIs(n2, "&") || tokenIs(n2, "&&") || tokenIs(n2, ",") ||
                                    tokenIs(n2, ")")) &&
            !tokenIs(n2, ",") && !tokenIs(n2, ")"))
            return true;
        if (n2.kind == TokKind::Identifier) return true;  // "Foo x(Bar b)"
    }
    return false;
}

void Parser::parseParams(Node& params, bool& variadic) {
    params.kind = "Params";
    begin(params);
    expect("(", "to open parameter list");
    if (accept(")")) {
        finish(params);
        return;
    }
    if (is("void") && isAt(1, ")")) {
        advance();
        advance();
        finish(params);
        return;
    }
    while (!atEnd()) {
        if (accept("...")) {
            variadic = true;
            break;
        }
        Node prm("Param");
        begin(prm);
        DeclSpec ps = parseDeclSpecifiers(nullptr, Ctx::Param);
        if (!ps.ok) fail("expected parameter declaration");
        Declarator d = parseDeclarator(Ctx::Param, true);
        if (is("(")) skipBalanced("(", ")");
        prm.name = d.name;
        prm.type = ps.type;
        int ptr = d.pointer + (d.isArray ? 1 : 0);
        if (ptr) prm.set("pointer", std::to_string(ptr));
        if (d.reference) prm.flag("reference");
        if (d.isArray) prm.flag("array");
        if (ps.isConst) prm.flag("const");
        if (!d.ptrSuffix.empty()) prm.set("declarator", d.ptrSuffix);
        if (accept("=")) {
            size_t a = p_;
            if (is("{")) parseInitList();
            else parseAssignment();
            prm.set("default", textRange(a, p_));
        }
        finish(prm);
        params.kids.push_back(std::move(prm));
        if (accept("...")) variadic = true;
        if (!accept(",")) break;
    }
    expect(")", "to close parameter list");
    finish(params);
}

Node Parser::makeVarDecl(const DeclSpec& s, const Declarator& d, Ctx ctx) const {
    Node v("VarDecl");
    v.name = d.name;
    v.type = s.type;
    v.line = d.line;
    v.col = d.col;
    if (d.pointer) v.set("pointer", std::to_string(d.pointer));
    if (d.reference) v.flag("reference");
    if (d.isArray) {
        v.flag("array");
        v.set("array_size", d.arraySize);
        v.set("array_dims", d.arrayDims);
    }
    if (s.isStatic) v.flag("static");
    if (s.isExtern) v.flag("extern");
    if (s.isConst) v.flag("const");
    if (s.isConstexpr) v.flag("constexpr");
    if (d.funcPtr) v.flag("function_pointer");
    v.set("scope", ctx == Ctx::Global ? "global" : ctx == Ctx::Member ? "member" : "local");
    if (!d.bindings.empty()) {
        std::string b;
        for (auto& x : d.bindings) b += (b.empty() ? "" : ",") + x;
        v.set("bindings", b);
    }
    return v;
}

void Parser::parseInitializer(Node& var) {
    if (accept("=")) {
        var.set("init", "=");
        if (is("{")) var.kids.push_back(parseInitList());
        else var.kids.push_back(parseAssignment());
    } else if (is("{")) {
        var.set("init", "brace");
        var.kids.push_back(parseInitList());
    } else if (is("(")) {
        var.set("init", "ctor");
        advance();
        while (!atEnd() && !is(")")) {
            if (is("{")) var.kids.push_back(parseInitList());
            else var.kids.push_back(parseAssignment());
            if (!accept(",")) break;
        }
        expect(")", "to close constructor arguments");
    }
}

void Parser::parseDeclaration(std::vector<Node>& out, Ctx ctx) {
    std::string tparams = templateParams_;
    templateParams_.clear();
    int startLine = cur().line, startCol = cur().col;
    DeclSpec s = parseDeclSpecifiers(&out, ctx);

    if (is(";") && s.ok && s.ctorName.empty()) {
        // "struct X {...};" or a forward declaration "class X;"
        if (!s.hasRecordDef && (s.type.rfind("struct ", 0) == 0 || s.type.rfind("class ", 0) == 0 ||
                                s.type.rfind("union ", 0) == 0 || s.type.rfind("enum ", 0) == 0)) {
            Node fwd("Record");
            fwd.line = startLine;
            fwd.col = startCol;
            fwd.name = s.type.substr(s.type.find(' ') + 1);
            fwd.set("kind", s.type.substr(0, s.type.find(' ')));
            fwd.flag("forward");
            if (s.isFriend) fwd.flag("friend");
            advance();
            finish(fwd);
            out.push_back(std::move(fwd));
            return;
        }
        advance();
        return;
    }

    if (!s.ctorName.empty()) {
        Declarator d;
        d.name = s.ctorName;
        d.line = s.ctorLine;
        d.col = s.ctorCol;
        parseParams(d.params, d.variadic);
        d.isFunction = true;
        if (!tparams.empty()) templateParams_ = tparams;
        buildFunction(out, s, d, ctx, true);
        return;
    }

    if (!s.ok) {
        bool special = is("~") || is("operator") ||
                       (ctx == Ctx::Member && isIdent() && !classStack_.empty() &&
                        cur().text == classStack_.back() && isAt(1, "("));
        bool implicitInt = ctx == Ctx::Global && isIdent() && isAt(1, "(");
        if (special || implicitInt) {
            Declarator d = parseDeclarator(ctx, false);
            if (!d.isFunction) fail("expected '(' after function name");
            if (implicitInt && !special) s.type = "int";
            if (!tparams.empty()) templateParams_ = tparams;
            buildFunction(out, s, d, ctx, special);
            return;
        }
        fail("expected a declaration");
    }

    while (true) {
        Declarator d = parseDeclarator(ctx, ctx == Ctx::Member);
        if (s.isTypedef) {
            Node td("Typedef");
            td.name = d.name;
            td.type = s.type + d.ptrSuffix;
            td.line = d.line;
            td.col = d.col;
            if (d.isFunction) td.flag("function_type");
            if (!d.name.empty()) typeNames_.insert(d.name);
            finish(td);
            out.push_back(std::move(td));
        } else if (d.isFunction) {
            if (!tparams.empty()) templateParams_ = tparams;
            buildFunction(out, s, d, ctx, false);
            return;
        } else {
            Node v = makeVarDecl(s, d, ctx);
            if (ctx == Ctx::Member && accept(":")) {
                size_t a = p_;
                parseConditional();
                v.set("bitfield", textRange(a, p_));
            }
            parseInitializer(v);
            finish(v);
            out.push_back(std::move(v));
        }
        if (!accept(",")) break;
    }
    expect(";", "after declaration");
}

void Parser::buildFunction(std::vector<Node>& out, const DeclSpec& s, Declarator& d, Ctx ctx,
                           bool special) {
    Node fn("Function");
    fn.name = d.name;
    fn.type = special ? std::string() : s.type + d.ptrSuffix;
    fn.line = d.line;
    fn.col = d.col;
    if (s.isStatic) fn.flag("static");
    if (s.isInline) fn.flag("inline");
    if (s.isVirtual) fn.flag("virtual");
    if (s.isExtern) fn.flag("extern");
    if (s.isFriend) fn.flag("friend");
    if (d.variadic) fn.flag("variadic");
    if (d.pointer) fn.set("pointer", std::to_string(d.pointer));
    fn.set("param_count", std::to_string(d.params.kids.size()));
    std::string cls;
    if (ctx == Ctx::Member && !classStack_.empty() && !s.isFriend) cls = classStack_.back();
    else if (d.name.find("::") != std::string::npos) cls = qualifierOf(d.name);
    if (!cls.empty()) {
        fn.flag("method");
        fn.set("class", cls);
        std::string b = baseName(d.name);
        if (b == baseName(cls)) fn.flag("constructor");
        else if (!b.empty() && b[0] == '~') fn.flag("destructor");
    }
    if (baseName(d.name).rfind("operator", 0) == 0) fn.flag("operator");
    if (!templateParams_.empty()) {
        fn.set("template_params", templateParams_);
        templateParams_.clear();
    }
    fn.kids.push_back(std::move(d.params));
    parseFunctionTail(fn);
    finish(fn);
    out.push_back(std::move(fn));
}

void Parser::parseFunctionTail(Node& fn) {
    while (!atEnd()) {
        if (skipAttributes()) continue;
        if (is("const")) {
            fn.flag("const_method");
            advance();
            continue;
        }
        if (is("volatile") || is("&") || is("&&") || is("override") || is("final") ||
            is("mutable") || is("constexpr")) {
            advance();
            continue;
        }
        if (is("noexcept") || is("throw")) {
            advance();
            if (is("(")) skipBalanced("(", ")");
            continue;
        }
        if (is("->")) {
            advance();
            DeclSpec rs = parseDeclSpecifiers(nullptr, Ctx::Param);
            Declarator rd = parseDeclarator(Ctx::Param, true);
            fn.type = rs.type + rd.ptrSuffix;
            continue;
        }
        if (is("requires")) {
            advance();
            while (!atEnd() && !is("{") && !is(";")) {
                if (is("(")) skipBalanced("(", ")");
                else advance();
            }
            continue;
        }
        if (isIdent() && allCaps(cur().text) && !isAt(1, "(") && !isAt(1, "::")) {
            advance();  // trailing macro, e.g. Q_DECL_OVERRIDE
            continue;
        }
        break;
    }
    if (accept("=")) {
        if (is("0") || is("default") || is("delete")) {
            fn.set("special", cur().text);
            advance();
        }
        expect(";", "after function declaration");
        return;
    }
    if (is(":")) {  // constructor initializer list
        advance();
        Node inits("CtorInits");
        begin(inits);
        while (!atEnd() && !is("{")) {
            Node mi("MemberInit");
            begin(mi);
            mi.name = parseQualifiedName(true);
            if (is("(")) {
                advance();
                while (!atEnd() && !is(")")) {
                    if (is("{")) mi.kids.push_back(parseInitList());
                    else mi.kids.push_back(parseAssignment());
                    accept("...");
                    if (!accept(",")) break;
                }
                expect(")", "in member initializer");
            } else if (is("{")) {
                mi.kids.push_back(parseInitList());
            } else {
                fail("expected '(' or '{' in member initializer");
            }
            accept("...");
            finish(mi);
            inits.kids.push_back(std::move(mi));
            if (!accept(",")) break;
        }
        finish(inits);
        fn.kids.push_back(std::move(inits));
    }
    if (is("{")) {
        fn.kids.push_back(parseBlock());
        fn.flag("definition");
        return;
    }
    if (is("try")) {
        fn.kids.push_back(parseTry());
        fn.flag("definition");
        return;
    }
    expect(";", "after function declaration");
}

std::string Parser::parseTypeId() {
    size_t a = p_;
    DeclSpec s = parseDeclSpecifiers(nullptr, Ctx::Param);
    if (!s.ok) fail("expected a type");
    parseDeclarator(Ctx::Param, true);
    return textRange(a, p_);
}

// ---------------------------------------------------------------------------
// statements
// ---------------------------------------------------------------------------

Node Parser::parseBlock() {
    DepthGuard guard(*this);
    Node b("Block");
    begin(b);
    expect("{", "to open block");
    while (!is("}") && !atEnd()) parseStatementInto(b.kids);
    expect("}", "to close block");
    finish(b);
    return b;
}

void Parser::parseStatementInto(std::vector<Node>& out) {
    size_t start = p_;
    try {
        out.push_back(parseStatement());
    } catch (const ParseError& e) {
        errors_.push_back({e.line, e.col, e.message});
        Node err("Error");
        err.value = e.message;
        err.line = e.line;
        err.col = e.col;
        recover(start);
        finish(err);
        out.push_back(std::move(err));
    }
    if (p_ == start && !atEnd() && !is("}")) advance();
}

Node Parser::parseStatement() {
    DepthGuard guard(*this);
    const Token& c = cur();
    if (c.kind == TokKind::Keyword || c.kind == TokKind::Punct || c.kind == TokKind::Identifier) {
        const std::string& w = c.text;
        if (w == "{") return parseBlock();
        if (w == ";") {
            Node e("Empty");
            begin(e);
            advance();
            finish(e);
            return e;
        }
        if (w == "if") return parseIf();
        if (w == "while") {
            Node n("While");
            begin(n);
            advance();
            expect("(", "after 'while'");
            n.kids.push_back(parseConditionClause());
            expect(")", "after while condition");
            n.kids.push_back(parseStatement());
            finish(n);
            return n;
        }
        if (w == "do") {
            Node n("DoWhile");
            begin(n);
            advance();
            n.kids.push_back(parseStatement());
            expect("while", "after do-body");
            expect("(", "after 'while'");
            n.kids.push_back(parseExpression());
            expect(")", "after do-while condition");
            expect(";", "after do-while");
            finish(n);
            return n;
        }
        if (w == "for") return parseFor();
        if (w == "switch") {
            Node n("Switch");
            begin(n);
            advance();
            expect("(", "after 'switch'");
            n.kids.push_back(parseConditionClause());
            expect(")", "after switch condition");
            n.kids.push_back(parseStatement());
            finish(n);
            return n;
        }
        if (w == "case") {
            Node n("Case");
            begin(n);
            advance();
            n.kids.push_back(parseConditional());
            if (accept("...")) parseConditional();
            expect(":", "after case label");
            finish(n);
            return n;
        }
        if (w == "default" && isAt(1, ":")) {
            Node n("Default");
            begin(n);
            advance();
            advance();
            finish(n);
            return n;
        }
        if (w == "break" || w == "continue") {
            Node n(w == "break" ? "Break" : "Continue");
            begin(n);
            advance();
            expect(";", w == "break" ? "after 'break'" : "after 'continue'");
            finish(n);
            return n;
        }
        if (w == "return" || w == "co_return") {
            Node n("Return");
            begin(n);
            advance();
            if (!is(";")) n.kids.push_back(is("{") ? parseInitList() : parseExpression());
            expect(";", "after return statement");
            finish(n);
            return n;
        }
        if (w == "goto") {
            Node n("Goto");
            begin(n);
            advance();
            if (isIdent()) {
                n.name = cur().text;
                advance();
            }
            expect(";", "after goto");
            finish(n);
            return n;
        }
        if (w == "try") return parseTry();
        if (w == "using") {
            std::vector<Node> tmp;
            parseUsing(tmp);
            return tmp.empty() ? Node("Empty") : std::move(tmp[0]);
        }
        if (w == "static_assert" || w == "_Static_assert") {
            Node n("Empty");
            begin(n);
            advance();
            skipBalanced("(", ")");
            accept(";");
            finish(n);
            return n;
        }
        if (w == "asm" || w == "__asm" || w == "__asm__") {
            Node n("Asm");
            begin(n);
            advance();
            while (isIdent() || is("volatile")) advance();
            if (is("(")) skipBalanced("(", ")");
            else if (is("{")) skipBalanced("{", "}");
            accept(";");
            finish(n);
            return n;
        }
        if (c.kind == TokKind::Identifier && isAt(1, ":") && !isAt(1, "::")) {
            Node n("Label");
            begin(n);
            n.name = w;
            advance();
            advance();
            finish(n);
            return n;
        }
    }
    if (isDeclarationStart()) return parseSimpleDeclaration();

    Node st("ExprStmt");
    begin(st);
    Node e = parseExpression();
    if (e.kind == "Call" && allCaps(baseName(e.name)) && is("{")) {
        // Block-introducing macro, e.g. SECTION("name") { ... } or Q_FOREACH(...) { ... }
        Node ms("MacroStmt");
        ms.line = e.line;
        ms.col = e.col;
        ms.name = e.name;
        ms.kids.push_back(std::move(e));
        ms.kids.push_back(parseBlock());
        finish(ms);
        return ms;
    }
    bool macroLike = e.kind == "Call" && allCaps(e.name) && cur().line > code_[p_ - 1].endLine;
    st.kids.push_back(std::move(e));
    if (!macroLike || is(";")) expect(";", "after expression");
    finish(st);
    return st;
}

Node Parser::parseIf() {
    Node n("If");
    begin(n);
    advance();  // if
    accept("constexpr");
    accept("!");  // C++23 "if !consteval" (rare)
    expect("(", "after 'if'");
    Node cond = parseConditionClause();
    bool hasInit = false;
    Node init;
    if (accept(";")) {  // C++17 if (init; cond)
        hasInit = true;
        if (cond.kind == "VarDecl") {
            init = Node("DeclStmt");
            init.line = cond.line;
            init.col = cond.col;
            init.endLine = cond.endLine;
            init.endCol = cond.endCol;
            init.kids.push_back(std::move(cond));
        } else {
            init = Node("ExprStmt");
            init.line = cond.line;
            init.col = cond.col;
            init.endLine = cond.endLine;
            init.endCol = cond.endCol;
            init.kids.push_back(std::move(cond));
        }
        cond = parseConditionClause();
    }
    expect(")", "after if condition");
    n.kids.push_back(std::move(cond));
    n.kids.push_back(parseStatement());
    if (accept("else")) {
        n.kids.push_back(parseStatement());
        n.flag("has_else");
    }
    finish(n);
    if (!hasInit) return n;
    Node wrap("Block");
    wrap.flag("synthetic");
    wrap.line = n.line;
    wrap.col = n.col;
    wrap.endLine = n.endLine;
    wrap.endCol = n.endCol;
    wrap.kids.push_back(std::move(init));
    wrap.kids.push_back(std::move(n));
    return wrap;
}

Node Parser::parseConditionClause() {
    if (isDeclarationStart()) {
        DeclSpec s = parseDeclSpecifiers(nullptr, Ctx::Local);
        Declarator d = parseDeclarator(Ctx::Local, false);
        Node v = makeVarDecl(s, d, Ctx::Local);
        parseInitializer(v);
        finish(v);
        return v;
    }
    return parseExpression();
}

Node Parser::parseFor() {
    Node n("For");
    begin(n);
    advance();  // for
    accept("co_await");
    expect("(", "after 'for'");
    // Detect range-based for: a ':' at depth 0 before ';' or ')'.
    bool range = false;
    {
        int paren = 0, brace = 0, ternary = 0;
        for (size_t i = p_; i < code_.size(); ++i) {
            const Token& t = code_[i];
            if (t.kind == TokKind::End) break;
            if (t.kind == TokKind::String || t.kind == TokKind::Char) continue;
            const std::string& x = t.text;
            if (x == "(" || x == "[") paren++;
            else if (x == ")" || x == "]") {
                if (paren == 0) break;
                paren--;
            } else if (x == "{") brace++;
            else if (x == "}") brace--;
            else if (paren == 0 && brace == 0) {
                if (x == ";") break;
                if (x == "?") ternary++;
                else if (x == ":") {
                    if (ternary > 0) ternary--;
                    else {
                        range = true;
                        break;
                    }
                }
            }
        }
    }
    if (range) {
        n.kind = "ForRange";
        advanced_ = true;
        DeclSpec s = parseDeclSpecifiers(nullptr, Ctx::Local);
        Declarator d = parseDeclarator(Ctx::Local, false);
        Node v = makeVarDecl(s, d, Ctx::Local);
        v.flag("range_var");
        finish(v);
        n.kids.push_back(std::move(v));
        expect(":", "in range-based for");
        n.kids.push_back(is("{") ? parseInitList() : parseExpression());
        expect(")", "after for-range");
        n.kids.push_back(parseStatement());
        finish(n);
        return n;
    }
    // init
    if (is(";")) {
        Node e("Empty");
        begin(e);
        advance();
        finish(e);
        n.kids.push_back(std::move(e));
    } else if (isDeclarationStart()) {
        n.kids.push_back(parseSimpleDeclaration());
    } else {
        Node st("ExprStmt");
        begin(st);
        st.kids.push_back(parseExpression());
        expect(";", "after for-init");
        finish(st);
        n.kids.push_back(std::move(st));
    }
    // condition
    if (is(";")) {
        Node e("Empty");
        begin(e);
        finish(e);
        n.kids.push_back(std::move(e));
    } else {
        n.kids.push_back(parseConditionClause());
    }
    expect(";", "after for-condition");
    // step
    if (is(")")) {
        Node e("Empty");
        begin(e);
        finish(e);
        n.kids.push_back(std::move(e));
    } else {
        n.kids.push_back(parseExpression());
    }
    expect(")", "after for-clauses");
    n.kids.push_back(parseStatement());
    finish(n);
    return n;
}

Node Parser::parseTry() {
    advanced_ = true;
    Node n("Try");
    begin(n);
    advance();  // try
    n.kids.push_back(parseBlock());
    while (is("catch")) {
        Node c("Catch");
        begin(c);
        advance();
        expect("(", "after 'catch'");
        if (accept("...")) {
            c.flag("catch_all");
        } else {
            DeclSpec s = parseDeclSpecifiers(nullptr, Ctx::Param);
            Declarator d = parseDeclarator(Ctx::Param, true);
            Node prm("Param");
            prm.name = d.name;
            prm.type = s.type;
            prm.line = d.line;
            prm.col = d.col;
            finish(prm);
            c.kids.push_back(std::move(prm));
        }
        expect(")", "after catch parameter");
        c.kids.push_back(parseBlock());
        finish(c);
        n.kids.push_back(std::move(c));
    }
    finish(n);
    return n;
}

Node Parser::parseSimpleDeclaration() {
    Node ds("DeclStmt");
    begin(ds);
    parseDeclaration(ds.kids, Ctx::Local);
    finish(ds);
    return ds;
}

bool Parser::isDeclarationStart() {
    const Token& c = cur();
    if (c.kind == TokKind::Keyword) {
        const std::string& w = c.text;
        if (kBuiltinType.count(w) || kCv.count(w) || w == "static" || w == "extern" ||
            w == "register" || w == "constexpr" || w == "struct" || w == "class" ||
            w == "union" || w == "enum" || w == "typename" || w == "thread_local" ||
            w == "inline" || w == "mutable" || w == "typedef" || w == "decltype" ||
            w == "alignas" || w == "constinit")
            return true;
        return false;
    }
    if (c.kind == TokKind::Identifier && kBuiltinType.count(c.text)) return true;  // __int64
    if (!(c.kind == TokKind::Identifier || is("::"))) return false;
    if (c.kind == TokKind::Identifier && skipAttributes()) return true;

    size_t m = p_;
    bool result = false;
    try {
        std::string qn = parseQualifiedName(true);
        bool known = isKnownType(qn);
        while (kCv.count(cur().text)) advance();
        int ptrOps = 0;
        while (is("*") || is("&") || is("&&")) {
            ptrOps++;
            advance();
            while (kCv.count(cur().text)) advance();
        }
        if (isIdent() && kCallConv.count(cur().text)) advance();
        if (isIdent()) {
            const Token& nx = at(1);
            bool declFollow = tokenIs(nx, "=") || tokenIs(nx, ";") || tokenIs(nx, ",") ||
                              tokenIs(nx, "[") || tokenIs(nx, "{") || tokenIs(nx, ":") ||
                              tokenIs(nx, ")");
            if (ptrOps == 0) result = true;
            else if (tokenIs(nx, "(")) result = known;
            else result = declFollow || known;
        } else if (is("[") && qn == "auto") {
            result = true;
        } else if (is("(") && ptrOps == 0 && isAt(1, "*") && known) {
            result = true;  // function pointer "Type (*fp)(...)"
        }
    } catch (const ParseError&) {
        result = false;
    }
    p_ = m;
    return result;
}

bool Parser::looksLikeTypeInParens() {
    // cur is "("
    const Token& n = at(1);
    if (n.kind == TokKind::Keyword)
        return kBuiltinType.count(n.text) || kCv.count(n.text) || n.text == "struct" ||
               n.text == "class" || n.text == "enum" || n.text == "union" ||
               n.text == "typename" || n.text == "decltype";
    if (n.kind != TokKind::Identifier && !tokenIs(n, "::")) return false;
    size_t m = p_;
    bool result = false;
    try {
        advance();
        std::string qn = parseQualifiedName(true);
        bool known = isKnownType(qn);
        int ptrOps = 0;
        while (is("*") || is("&") || kCv.count(cur().text)) {
            if (!kCv.count(cur().text)) ptrOps++;
            advance();
        }
        if (is(")") && isAt(1, "(") && isAt(2, ")")) {
            result = false;  // "(name)()" calls a parenthesised function name
        } else if (is(")")) {
            if (known || ptrOps > 0) result = true;
            else {
                const Token& after = at(1);
                result = after.kind == TokKind::Identifier || after.kind == TokKind::Integer ||
                         after.kind == TokKind::Float || after.kind == TokKind::String ||
                         after.kind == TokKind::Char || tokenIs(after, "sizeof");
                // "(x) y" is not a valid expression, so it must be a cast; but
                // never treat an all-lowercase single name followed by '(' as cast.
            }
        }
    } catch (const ParseError&) {
        result = false;
    }
    p_ = m;
    return result;
}

bool Parser::looksLikeCast() { return is("(") && looksLikeTypeInParens(); }

// ---------------------------------------------------------------------------
// expressions
// ---------------------------------------------------------------------------

Node Parser::parseExpression() {
    Node e = parseAssignment();
    while (is(",")) {
        Node b("Binary");
        b.name = ",";
        b.line = e.line;
        b.col = e.col;
        advance();
        Node r = parseAssignment();
        b.kids.push_back(std::move(e));
        b.kids.push_back(std::move(r));
        finish(b);
        e = std::move(b);
    }
    return e;
}

Node Parser::parseAssignment() {
    DepthGuard guard(*this);
    if (is("throw")) {
        Node t("Throw");
        begin(t);
        advance();
        if (!is(";") && !is(")") && !is(",") && !is("}")) t.kids.push_back(parseAssignment());
        finish(t);
        return t;
    }
    Node lhs = parseConditional();
    if ((cur().kind == TokKind::Operator) && isAssignOp(cur().text)) {
        Node a("Assign");
        a.name = cur().text;
        a.line = lhs.line;
        a.col = lhs.col;
        advance();
        Node rhs = is("{") ? parseInitList() : parseAssignment();
        a.kids.push_back(std::move(lhs));
        a.kids.push_back(std::move(rhs));
        finish(a);
        return a;
    }
    return lhs;
}

Node Parser::parseConditional() {
    Node c = parseBinary(1);
    if (is("?")) {
        Node t("Ternary");
        t.line = c.line;
        t.col = c.col;
        advance();
        Node a = is(":") ? Node("Empty") : parseExpression();  // GNU "a ?: b"
        expect(":", "in conditional expression");
        Node b = parseAssignment();
        t.kids.push_back(std::move(c));
        t.kids.push_back(std::move(a));
        t.kids.push_back(std::move(b));
        finish(t);
        return t;
    }
    return c;
}

Node Parser::parseBinary(int minPrec) {
    Node lhs = parseUnary();
    while (true) {
        const Token& t = cur();
        if (t.kind != TokKind::Operator) break;
        int prec = binaryPrecedence(t.text);
        if (prec < 0 || prec < minPrec) break;
        Node b("Binary");
        b.name = t.text;
        b.line = lhs.line;
        b.col = lhs.col;
        advance();
        Node rhs = parseBinary(prec + 1);
        b.kids.push_back(std::move(lhs));
        b.kids.push_back(std::move(rhs));
        finish(b);
        lhs = std::move(b);
    }
    return lhs;
}

Node Parser::parseUnary() {
    DepthGuard guard(*this);
    const Token& c = cur();
    if (c.kind == TokKind::Operator &&
        (c.text == "++" || c.text == "--" || c.text == "+" || c.text == "-" || c.text == "!" ||
         c.text == "~" || c.text == "*" || c.text == "&" || c.text == "&&")) {
        Node u("Unary");
        begin(u);
        u.name = c.text;
        u.flag("prefix");
        advance();
        u.kids.push_back(parseUnary());
        finish(u);
        return u;
    }
    if (is("sizeof") || is("alignof") || is("_Alignof") || is("__alignof__")) {
        Node s("Sizeof");
        begin(s);
        s.name = cur().text;
        advance();
        accept("...");
        if (is("(") && looksLikeTypeInParens()) {
            advance();
            s.type = parseTypeId();
            expect(")", "after sizeof type");
        } else {
            s.kids.push_back(parseUnary());
        }
        finish(s);
        return s;
    }
    if (is("new") || (is("::") && isAt(1, "new"))) return parseNew();
    if (is("delete") || (is("::") && isAt(1, "delete"))) {
        Node d("Delete");
        begin(d);
        accept("::");
        advance();
        if (is("[") && isAt(1, "]")) {
            advance();
            advance();
            d.flag("array");
        }
        d.kids.push_back(parseUnary());
        finish(d);
        return d;
    }
    if (is("co_await") || is("co_yield")) {
        advance();
        return parseUnary();
    }
    if (looksLikeCast()) {
        Node cast("Cast");
        begin(cast);
        advance();
        cast.type = parseTypeId();
        expect(")", "after cast type");
        cast.set("style", "c");
        if (is("{")) cast.kids.push_back(parseInitList());
        else cast.kids.push_back(parseUnary());
        finish(cast);
        return cast;
    }
    return parsePostfix(parsePrimary());
}

Node Parser::parseNew() {
    Node n("New");
    begin(n);
    accept("::");
    advance();  // new
    if (is("(")) {
        // "new (place) T(...)" is placement new; "new (T)" a parenthesised type.
        size_t close = findMatching(p_);
        bool placement = false;
        if (close != std::string::npos && close + 1 < code_.size()) {
            const Token& after = code_[close + 1];
            placement = after.kind == TokKind::Identifier || tokenIs(after, "::") ||
                        (after.kind == TokKind::Keyword && (kBuiltinType.count(after.text) ||
                                                            kCv.count(after.text) ||
                                                            after.text == "struct"));
        }
        if (!placement && looksLikeTypeInParens()) {
            advance();
            n.type = parseTypeId();
            expect(")", "after new type");
        } else {
            size_t a = p_;
            skipBalanced("(", ")");
            n.set("placement", textRange(a, p_));
        }
    }
    if (n.type.empty()) {
        size_t a = p_;
        DeclSpec s = parseDeclSpecifiers(nullptr, Ctx::Param);
        if (!s.ok) fail("expected type after 'new'");
        while (is("*") || is("&")) advance();
        n.type = textRange(a, p_);
    }
    if (is("[")) {
        n.flag("array");
        advance();
        n.kids.push_back(parseExpression());
        expect("]", "after new[] size");
        while (is("[")) skipBalanced("[", "]");
    }
    if (is("(")) {
        n.set("init", "ctor");
        advance();
        while (!atEnd() && !is(")")) {
            n.kids.push_back(is("{") ? parseInitList() : parseAssignment());
            if (!accept(",")) break;
        }
        expect(")", "after new initializer");
    } else if (is("{")) {
        n.set("init", "brace");
        n.kids.push_back(parseInitList());
    }
    finish(n);
    return n;
}

void Parser::parseArgs(Node& call, const char* close) {
    while (!atEnd() && !is(close)) {
        call.kids.push_back(is("{") ? parseInitList() : parseAssignment());
        accept("...");
        if (!accept(",")) break;
    }
    expect(close, "to close argument list");
}

Node Parser::parsePostfix(Node e) {
    while (true) {
        if (is("(")) {
            Node call("Call");
            call.line = e.line;
            call.col = e.col;
            if (e.kind == "Ident") call.name = e.name;
            else if (e.kind == "Member") call.name = e.name;
            advance();
            call.kids.push_back(std::move(e));
            parseArgs(call, ")");
            finish(call);
            e = std::move(call);
        } else if (is("[")) {
            Node idx("Index");
            idx.line = e.line;
            idx.col = e.col;
            advance();
            idx.kids.push_back(std::move(e));
            idx.kids.push_back(parseExpression());
            expect("]", "after subscript");
            finish(idx);
            e = std::move(idx);
        } else if (is(".") || is("->")) {
            Node m("Member");
            m.line = e.line;
            m.col = e.col;
            m.set("op", cur().text);
            advance();
            accept("template");
            if (is("~")) {
                advance();
                m.name = "~";
            }
            if (isIdent()) {
                m.name += cur().text;
                advance();
                if (is("<")) {
                    std::string targs;
                    tryTemplateArgs(false, targs);
                }
            } else if (is("operator")) {
                m.name = parseOperatorName();
            } else {
                fail("expected member name");
            }
            m.kids.push_back(std::move(e));
            finish(m);
            e = std::move(m);
        } else if (is("++") || is("--")) {
            Node u("Unary");
            u.line = e.line;
            u.col = e.col;
            u.name = cur().text;
            u.flag("postfix");
            advance();
            u.kids.push_back(std::move(e));
            finish(u);
            e = std::move(u);
        } else {
            break;
        }
    }
    return e;
}

Node Parser::parseStringLiteral() {
    Node lit("Literal");
    begin(lit);
    lit.set("lit", "string");
    std::string value;
    int pieces = 0;
    while (true) {
        if (cur().kind == TokKind::String) {
            const std::string& raw = cur().text;
            size_t q = raw.find('"');
            std::string body;
            if (q != std::string::npos && q > 0 && raw[q - 1] == 'R') {
                size_t open = raw.find('(', q);
                size_t close = raw.rfind(')');
                if (open != std::string::npos && close != std::string::npos && close > open)
                    body = raw.substr(open + 1, close - open - 1);
                lit.flag("raw");
            } else if (q != std::string::npos && raw.size() >= q + 2) {
                body = raw.substr(q + 1, raw.size() - q - 2);
            }
            if (q > 0) lit.set("prefix", raw.substr(0, q));
            value += body;
            pieces++;
            advance();
        } else if (isIdent() && allCaps(cur().text) && at(1).kind == TokKind::String && pieces > 0) {
            lit.flag("has_macro");  // "%" PRIu64 "\n"
            advance();
        } else {
            break;
        }
    }
    if (pieces > 1) lit.set("pieces", std::to_string(pieces));
    lit.value = value;
    finish(lit);
    return lit;
}

Node Parser::parseInitList() {
    DepthGuard guard(*this);
    Node l("InitList");
    begin(l);
    expect("{", "to open initializer list");
    while (!atEnd() && !is("}")) {
        if ((is(".") && isIdentAt(1)) || is("[")) {
            Node d("Designator");
            begin(d);
            if (is(".")) {
                advance();
                d.name = cur().text;
                advance();
            } else {
                size_t a = p_;
                skipBalanced("[", "]");
                d.name = textRange(a, p_);
            }
            accept("=");
            d.kids.push_back(is("{") ? parseInitList() : parseAssignment());
            finish(d);
            l.kids.push_back(std::move(d));
        } else {
            l.kids.push_back(is("{") ? parseInitList() : parseAssignment());
            accept("...");
        }
        if (!accept(",")) break;
    }
    expect("}", "to close initializer list");
    finish(l);
    return l;
}

Node Parser::parseLambda() {
    advanced_ = true;
    Node lam("Lambda");
    begin(lam);
    size_t a = p_;
    skipBalanced("[", "]");
    lam.set("captures", textRange(a, p_));
    if (is("<")) {
        std::string t;
        tryTemplateArgs(true, t);
    }
    Node params("Params");
    if (is("(")) {
        bool v = false;
        parseParams(params, v);
    }
    while (!atEnd() && !is("{")) {
        if (is("->")) {
            advance();
            parseTypeId();
        } else if (is("noexcept") && isAt(1, "(")) {
            advance();
            skipBalanced("(", ")");
        } else {
            advance();  // mutable, constexpr, noexcept, attributes
        }
    }
    lam.kids.push_back(std::move(params));
    lam.kids.push_back(parseBlock());
    finish(lam);
    return lam;
}

Node Parser::parsePrimary() {
    const Token& c = cur();
    switch (c.kind) {
        case TokKind::Integer:
        case TokKind::Float:
        case TokKind::Char: {
            Node lit("Literal");
            begin(lit);
            lit.set("lit", c.kind == TokKind::Integer ? "int" : c.kind == TokKind::Float ? "float" : "char");
            lit.value = c.text;
            advance();
            finish(lit);
            return lit;
        }
        case TokKind::String:
            return parseStringLiteral();
        default:
            break;
    }
    if (is("true") || is("false")) {
        Node lit("Literal");
        begin(lit);
        lit.set("lit", "bool");
        lit.value = c.text;
        advance();
        finish(lit);
        return lit;
    }
    if (is("nullptr")) {
        Node lit("Literal");
        begin(lit);
        lit.set("lit", "null");
        lit.value = "nullptr";
        advance();
        finish(lit);
        return lit;
    }
    if (is("this")) {
        Node t("This");
        begin(t);
        advance();
        finish(t);
        return t;
    }
    if (is("(")) {
        int line = c.line, col = c.col;
        advance();
        if (is("{")) {  // GNU statement expression ({ ... })
            Node blk = parseBlock();
            expect(")", "after statement expression");
            return blk;
        }
        Node e = parseExpression();
        expect(")", "to close parenthesised expression");
        e.flag("paren");
        e.set("paren_line", std::to_string(line));
        e.set("paren_col", std::to_string(col));
        return e;
    }
    if (is("{")) return parseInitList();
    if (is("[")) return parseLambda();
    if (is("static_cast") || is("dynamic_cast") || is("reinterpret_cast") || is("const_cast")) {
        Node cast("Cast");
        begin(cast);
        cast.set("style", c.text);
        advance();
        std::string targs;
        if (!is("<") || !tryTemplateArgs(true, targs)) fail("expected '<' after cast keyword");
        if (targs.size() >= 2) cast.type = targs.substr(1, targs.size() - 2);
        expect("(", "after cast type");
        cast.kids.push_back(parseExpression());
        expect(")", "after cast operand");
        finish(cast);
        return cast;
    }
    if (is("typeid") || is("noexcept") || is("alignof")) {
        Node t("Typeid");
        begin(t);
        t.name = c.text;
        advance();
        skipBalanced("(", ")");
        finish(t);
        return t;
    }
    if (c.kind == TokKind::Keyword && kBuiltinType.count(c.text) && (isAt(1, "(") || isAt(1, "{"))) {
        // functional cast: int(x), unsigned{y}
        Node cast("Cast");
        begin(cast);
        cast.type = c.text;
        cast.set("style", "functional");
        advance();
        if (is("{")) {
            cast.kids.push_back(parseInitList());
        } else {
            advance();
            if (!is(")")) cast.kids.push_back(parseExpression());
            expect(")", "after functional cast");
        }
        finish(cast);
        return cast;
    }
    if (c.kind == TokKind::Identifier || is("::") || is("operator") || is("~")) {
        Node id("Ident");
        begin(id);
        id.name = parseQualifiedName(false);
        finish(id);
        if (is("{") && isKnownType(id.name)) {  // Type{...} temporary
            Node call("Call");
            call.line = id.line;
            call.col = id.col;
            call.name = id.name;
            call.flag("brace");
            advance();
            call.kids.push_back(std::move(id));
            parseArgs(call, "}");
            finish(call);
            return call;
        }
        return id;
    }
    fail("expected expression");
}

}  // namespace cl
