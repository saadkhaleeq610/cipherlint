// CipherLint C++ front-end -- semantic analysis implementation.
#include "semantic.h"

#include <sstream>
#include <unordered_set>

namespace cl {

namespace {

const std::unordered_set<std::string> kScalarWords = {
    "int",      "char",     "short",    "long",     "float",     "double",   "unsigned",
    "signed",   "bool",     "_Bool",    "wchar_t",  "char8_t",   "char16_t", "char32_t",
    "size_t",   "ssize_t",  "ptrdiff_t", "intptr_t", "uintptr_t", "int8_t",  "int16_t",
    "int32_t",  "int64_t",  "uint8_t",  "uint16_t", "uint32_t",  "uint64_t", "__int64",
    "__int32",  "__int16",  "__int8",   "off_t",    "time_t",    "DWORD",    "BOOL",
    "UINT",     "WORD",     "BYTE"};

const std::unordered_set<std::string> kIgnoredTypeWords = {"const", "volatile", "static",
                                                           "register", "std::"};

const std::unordered_set<std::string> kNoReturnCalls = {
    "exit",         "_exit",     "_Exit",       "abort",      "quick_exit", "terminate",
    "std::exit",    "std::abort", "std::terminate", "std::quick_exit", "std::_Exit",
    "longjmp",      "siglongjmp", "__builtin_unreachable", "ExitProcess", "pthread_exit",
    "std::unreachable"};

bool isScalarType(const std::string& type) {
    std::istringstream in(type);
    std::string w;
    bool any = false;
    while (in >> w) {
        if (kIgnoredTypeWords.count(w)) continue;
        if (w.rfind("std::", 0) == 0) w = w.substr(5);
        if (!kScalarWords.count(w)) return false;
        any = true;
    }
    return any;
}

std::string baseOf(const std::string& name) {
    size_t p = name.rfind("::");
    return p == std::string::npos ? name : name.substr(p + 2);
}

bool isLiteralTrue(const Node& n) {
    if (n.kind != "Literal") return false;
    return n.value == "true" || n.value == "1";
}

}  // namespace

int Semantic::declare(Symbol s) {
    auto& scope = scopes_.back();
    auto it = scope.find(s.name);
    if (it != scope.end()) {
        Symbol& old = symbols_[it->second];
        // Merge redeclarations (prototype + definition, extern + definition).
        if (old.kind == s.kind) {
            if (s.isDefinition && !old.isDefinition) {
                int uses = old.uses, first = old.firstUse;
                old = s;
                old.uses += uses;
                old.firstUse = first ? first : s.firstUse;
            }
            return it->second;
        }
    }
    symbols_.push_back(std::move(s));
    int idx = (int)symbols_.size() - 1;
    scope[symbols_[idx].name] = idx;
    return idx;
}

int Semantic::lookup(const std::string& name) const {
    for (auto it = scopes_.rbegin(); it != scopes_.rend(); ++it) {
        auto f = it->find(name);
        if (f != it->end()) return f->second;
    }
    return -1;
}

void Semantic::run() {
    scopes_.clear();
    pushScope();  // global scope
    predeclare(tu_, "");
    visitTop(tu_);
    popScope();
}

void Semantic::declareVar(Node& v, const std::string& scope) {
    Symbol s;
    s.name = v.name;
    s.kind = scope == "member" ? "field" : "variable";
    s.type = v.type;
    s.scope = scope;
    s.function = scope == "local" ? function_ : "";
    s.line = v.line;
    s.col = v.col;
    s.pointer = v.has("pointer") ? std::stoi(v.attr("pointer")) : 0;
    s.isArray = v.has("array");
    s.arraySize = v.attr("array_size");
    s.isExtern = v.has("extern");
    s.isStatic = v.has("static");
    s.isConst = v.has("const") || v.has("constexpr");
    s.isReference = v.has("reference");
    s.isDefinition = !s.isExtern;
    bool hasInit = !v.kids.empty() || v.has("init");
    s.initialized = hasInit || scope != "local" || s.isStatic || s.isExtern ||
                    v.has("range_var") || v.has("bindings");
    s.scalar = !s.isArray && !s.isReference && (s.pointer > 0 || isScalarType(s.type));
    s.trackUninit = scope == "local" && !s.initialized && s.scalar;
    s.assignedSoFar = s.initialized;
    if (!v.kids.empty() && v.kids[0].kind == "Literal") {
        s.initLiteral = v.kids[0].attr("lit");
        s.initValue = v.kids[0].value;
    }
    if (v.has("bindings")) {
        std::string b = v.attr("bindings");
        size_t start = 0;
        while (start <= b.size()) {
            size_t c = b.find(',', start);
            Symbol bs = s;
            bs.name = b.substr(start, c == std::string::npos ? std::string::npos : c - start);
            declare(bs);
            if (c == std::string::npos) break;
            start = c + 1;
        }
        return;
    }
    if (!s.name.empty()) declare(s);
}

void Semantic::declareRecord(Node& rec, const std::string& scopeName) {
    if (rec.name.empty() && rec.has("forward")) return;
    Symbol s;
    s.name = rec.name.empty() ? "<anonymous>" : rec.name;
    s.kind = rec.attr("kind").empty() ? "struct" : rec.attr("kind");
    s.scope = scopeName;
    s.line = rec.line;
    s.col = rec.col;
    s.isDefinition = !rec.has("forward");
    s.initialized = true;
    declare(s);
    if (rec.has("forward")) return;
    // Member table used when visiting method bodies (in-class or out-of-class).
    auto& members = recordMembers_[baseOf(s.name)];
    for (Node& m : rec.kids) {
        if (m.kind == "VarDecl") {
            Symbol f;
            f.name = m.name;
            f.kind = "field";
            f.type = m.type;
            f.scope = "member";
            f.function = s.name;
            f.line = m.line;
            f.col = m.col;
            f.pointer = m.has("pointer") ? std::stoi(m.attr("pointer")) : 0;
            f.isArray = m.has("array");
            f.arraySize = m.attr("array_size");
            f.isStatic = m.has("static");
            f.initialized = true;
            f.isDefinition = true;
            symbols_.push_back(f);
            members.push_back(m.name);
            members.push_back(std::to_string(symbols_.size() - 1));
        } else if (m.kind == "Function") {
            Symbol f;
            f.name = baseOf(m.name);
            f.kind = "method";
            f.type = m.type;
            f.scope = "member";
            f.function = s.name;
            f.line = m.line;
            f.col = m.col;
            f.isMethod = true;
            f.isDefinition = m.has("definition");
            f.paramCount = m.has("param_count") ? std::stoi(m.attr("param_count")) : -1;
            f.initialized = true;
            symbols_.push_back(f);
            members.push_back(f.name);
            members.push_back(std::to_string(symbols_.size() - 1));
        } else if (m.kind == "Enum") {
            for (Node& e : m.kids) {
                Symbol en;
                en.name = e.name;
                en.kind = "enumerator";
                en.scope = "member";
                en.line = e.line;
                en.col = e.col;
                en.initialized = true;
                symbols_.push_back(en);
                members.push_back(e.name);
                members.push_back(std::to_string(symbols_.size() - 1));
            }
        } else if (m.kind == "Record") {
            declareRecord(m, "member");
        }
    }
}

void Semantic::predeclare(Node& container, const std::string& ns) {
    for (Node& k : container.kids) {
        if (k.kind == "Function") {
            Symbol s;
            s.name = k.name;
            s.kind = "function";
            s.type = k.type;
            s.scope = "global";
            s.line = k.line;
            s.col = k.col;
            s.isDefinition = k.has("definition");
            s.isStatic = k.has("static");
            s.isMethod = k.has("method");
            s.paramCount = k.has("param_count") ? std::stoi(k.attr("param_count")) : -1;
            s.initialized = true;
            if (!k.name.empty()) declare(s);
        } else if (k.kind == "VarDecl") {
            declareVar(k, "global");
        } else if (k.kind == "Record") {
            declareRecord(k, "global");
        } else if (k.kind == "Enum") {
            Symbol s;
            s.name = k.name.empty() ? "<anonymous>" : k.name;
            s.kind = "enum";
            s.scope = "global";
            s.line = k.line;
            s.col = k.col;
            s.initialized = true;
            s.isDefinition = true;
            declare(s);
            for (Node& e : k.kids) {
                Symbol en;
                en.name = e.name;
                en.kind = "enumerator";
                en.scope = "global";
                en.line = e.line;
                en.col = e.col;
                en.initialized = true;
                en.isDefinition = true;
                en.initValue = e.value;
                declare(en);
            }
        } else if (k.kind == "Typedef" || (k.kind == "Using" && !k.name.empty())) {
            Symbol s;
            s.name = k.name;
            s.kind = "typedef";
            s.type = k.kind == "Typedef" ? k.type : k.value;
            s.scope = "global";
            s.line = k.line;
            s.col = k.col;
            s.initialized = true;
            s.isDefinition = true;
            if (!s.name.empty()) declare(s);
        } else if (k.kind == "Macro") {
            Symbol s;
            s.name = k.name;
            s.kind = "macro";
            s.scope = "global";
            s.line = k.line;
            s.col = k.col;
            s.initialized = true;
            s.isDefinition = true;
            s.initValue = k.value;
            if (!s.name.empty()) declare(s);
        } else if (k.kind == "Namespace") {
            Symbol s;
            s.name = k.name;
            s.kind = "namespace";
            s.scope = "global";
            s.line = k.line;
            s.col = k.col;
            s.initialized = true;
            if (!s.name.empty()) declare(s);
            predeclare(k, ns.empty() ? k.name : ns + "::" + k.name);
        }
    }
}

void Semantic::visitTop(Node& container) {
    for (Node& k : container.kids) {
        if (k.kind == "Function") {
            if (k.has("definition")) visitFunction(k);
        } else if (k.kind == "VarDecl") {
            function_.clear();
            for (Node& init : k.kids) visitExpr(init);
        } else if (k.kind == "Record") {
            visitRecord(k);
        } else if (k.kind == "Namespace") {
            visitTop(k);
        }
    }
}

void Semantic::visitRecord(Node& rec) {
    if (rec.has("forward")) return;
    pushScope();
    auto it = recordMembers_.find(baseOf(rec.name.empty() ? "<anonymous>" : rec.name));
    if (it != recordMembers_.end()) {
        for (size_t i = 0; i + 1 < it->second.size(); i += 2)
            scopes_.back()[it->second[i]] = std::stoi(it->second[i + 1]);
    }
    for (Node& m : rec.kids) {
        if (m.kind == "Function" && m.has("definition")) visitFunction(m);
        else if (m.kind == "Record") visitRecord(m);
        else if (m.kind == "VarDecl") {
            for (Node& init : m.kids) visitExpr(init);
        }
    }
    popScope();
}

void Semantic::visitFunction(Node& fn) {
    std::string savedFn = function_;
    bool savedMethod = inMethod_;
    function_ = fn.name;
    inMethod_ = fn.has("method");

    pushScope();  // class members (if the class is known in this file)
    std::string cls = fn.attr("class");
    if (!cls.empty()) {
        auto it = recordMembers_.find(baseOf(cls));
        if (it != recordMembers_.end()) {
            for (size_t i = 0; i + 1 < it->second.size(); i += 2)
                scopes_.back()[it->second[i]] = std::stoi(it->second[i + 1]);
        }
    }
    if (fn.has("template_params")) {
        std::string tp = fn.attr("template_params");
        size_t start = 0;
        while (start < tp.size()) {
            size_t c = tp.find(',', start);
            Symbol s;
            s.name = tp.substr(start, c == std::string::npos ? std::string::npos : c - start);
            s.kind = "template_param";
            s.scope = "local";
            s.function = function_;
            s.line = fn.line;
            s.initialized = true;
            declare(s);
            if (c == std::string::npos) break;
            start = c + 1;
        }
    }
    pushScope();  // parameters
    Node* body = nullptr;
    for (Node& k : fn.kids) {
        if (k.kind == "Params") {
            for (Node& p : k.kids) {
                if (p.name.empty()) continue;
                Symbol s;
                s.name = p.name;
                s.kind = "parameter";
                s.type = p.type;
                s.scope = "param";
                s.function = function_;
                s.line = p.line;
                s.col = p.col;
                s.pointer = p.has("pointer") ? std::stoi(p.attr("pointer")) : 0;
                s.isReference = p.has("reference");
                s.isConst = p.has("const");
                s.initialized = true;
                s.assignedSoFar = true;
                s.isDefinition = true;
                declare(s);
            }
        } else if (k.kind == "CtorInits") {
            for (Node& mi : k.kids)
                for (Node& a : mi.kids) visitExpr(a);
        } else if (k.kind == "Block" || k.kind == "Try") {
            body = &k;
        }
    }
    if (body) {
        visitStmt(*body);
        fn.set("always_returns", alwaysReturns(*body) ? "1" : "0");
    }
    popScope();
    popScope();
    function_ = savedFn;
    inMethod_ = savedMethod;
}

void Semantic::visitVarDecl(Node& v) {
    for (Node& init : v.kids) visitExpr(init);
    declareVar(v, v.attr("scope").empty() ? "local" : v.attr("scope"));
}

void Semantic::visitStmt(Node& n) {
    const std::string& k = n.kind;
    if (k == "Block") {
        pushScope();
        for (Node& c : n.kids) visitStmt(c);
        popScope();
    } else if (k == "DeclStmt") {
        for (Node& c : n.kids) {
            if (c.kind == "VarDecl") visitVarDecl(c);
            else if (c.kind == "Record") {
                declareRecord(c, "local");
                visitRecord(c);
            } else if (c.kind == "Enum") {
                for (Node& e : c.kids) {
                    Symbol en;
                    en.name = e.name;
                    en.kind = "enumerator";
                    en.scope = "local";
                    en.function = function_;
                    en.line = e.line;
                    en.initialized = true;
                    declare(en);
                }
            } else if (c.kind == "Typedef") {
                Symbol s;
                s.name = c.name;
                s.kind = "typedef";
                s.type = c.type;
                s.scope = "local";
                s.function = function_;
                s.line = c.line;
                s.initialized = true;
                if (!s.name.empty()) declare(s);
            } else if (c.kind == "Function") {
                Symbol s;
                s.name = c.name;
                s.kind = "function";
                s.type = c.type;
                s.scope = "local";
                s.function = function_;
                s.line = c.line;
                s.initialized = true;
                if (!s.name.empty()) declare(s);
            }
        }
    } else if (k == "VarDecl") {
        visitVarDecl(n);
    } else if (k == "ExprStmt") {
        for (Node& c : n.kids) visitExpr(c);
    } else if (k == "If" || k == "Switch") {
        pushScope();
        if (!n.kids.empty()) {
            if (n.kids[0].kind == "VarDecl") visitVarDecl(n.kids[0]);
            else visitExpr(n.kids[0]);
        }
        for (size_t i = 1; i < n.kids.size(); ++i) visitStmt(n.kids[i]);
        popScope();
    } else if (k == "While") {
        pushScope();
        if (n.kids.size() >= 2) {
            if (n.kids[0].kind == "VarDecl") visitVarDecl(n.kids[0]);
            else visitExpr(n.kids[0]);
            visitStmt(n.kids[1]);
        }
        popScope();
    } else if (k == "DoWhile") {
        if (n.kids.size() >= 2) {
            visitStmt(n.kids[0]);
            visitExpr(n.kids[1]);
        }
    } else if (k == "For") {
        pushScope();
        if (n.kids.size() == 4) {
            visitStmt(n.kids[0]);
            if (n.kids[1].kind == "VarDecl") visitVarDecl(n.kids[1]);
            else visitExpr(n.kids[1]);
            visitExpr(n.kids[2]);
            visitStmt(n.kids[3]);
        }
        popScope();
    } else if (k == "ForRange") {
        pushScope();
        if (n.kids.size() == 3) {
            visitExpr(n.kids[1]);
            visitVarDecl(n.kids[0]);
            visitStmt(n.kids[2]);
        }
        popScope();
    } else if (k == "Return" || k == "Case") {
        for (Node& c : n.kids) visitExpr(c);
    } else if (k == "Try") {
        for (Node& c : n.kids) visitStmt(c);
    } else if (k == "Catch") {
        pushScope();
        for (Node& c : n.kids) {
            if (c.kind == "Param" && !c.name.empty()) {
                Symbol s;
                s.name = c.name;
                s.kind = "parameter";
                s.type = c.type;
                s.scope = "param";
                s.function = function_;
                s.line = c.line;
                s.initialized = true;
                s.assignedSoFar = true;
                declare(s);
            } else if (c.kind == "Block") {
                visitStmt(c);
            }
        }
        popScope();
    } else if (k == "Empty" || k == "Break" || k == "Continue" || k == "Goto" || k == "Label" ||
               k == "Default" || k == "Error" || k == "Using" || k == "Asm" || k == "Directive" ||
               k == "Include" || k == "Macro" || k == "MacroCall") {
        // nothing to resolve
    } else {
        visitExpr(n);
    }
}

void Semantic::useIdent(Node& id, bool read) {
    const std::string& name = id.name;
    int idx = lookup(name);
    if (idx < 0 && name.find("::") != std::string::npos) {
        std::string q = name.substr(0, name.rfind("::"));
        if (q.rfind("::", 0) == 0) q = q.substr(2);
        if (recordMembers_.count(baseOf(q)) || q.empty()) idx = lookup(baseOf(name));
    }
    if (idx >= 0) {
        Symbol& s = symbols_[idx];
        s.uses++;
        if (!s.firstUse) s.firstUse = id.line;
        if (read && sizeofDepth_ == 0 && s.trackUninit && !s.assignedSoFar && !s.uninitReported) {
            UninitUse u;
            u.name = name;
            u.function = function_;
            u.line = id.line;
            u.col = id.col;
            u.declLine = s.line;
            u.callee = argCallee_;
            u.argIndex = argIndex_;
            uninit_.push_back(u);
            s.uninitReported = true;
        }
        return;
    }
    Unresolved u;
    u.name = name;
    u.function = function_;
    u.line = id.line;
    u.col = id.col;
    u.isCall = false;
    u.inMethod = inMethod_;
    unresolved_.push_back(u);
}

void Semantic::markAssigned(Node& target) {
    if (target.kind != "Ident") return;
    int idx = lookup(target.name);
    if (idx < 0) return;
    symbols_[idx].assignedSoFar = true;
    symbols_[idx].assigns++;
}

bool Semantic::isInputStream(Node& n) {
    Node* cur = &n;
    while (cur->kind == "Binary" && cur->name == ">>" && !cur->kids.empty()) cur = &cur->kids[0];
    std::string name;
    if (cur->kind == "Ident") name = cur->name;
    else return false;
    std::string b = baseOf(name);
    if (b == "cin" || b == "wcin") return true;
    int idx = lookup(name);
    if (idx < 0) return false;
    const std::string& t = symbols_[idx].type;
    return t.find("istream") != std::string::npos || t.find("ifstream") != std::string::npos ||
           t.find("stringstream") != std::string::npos || t.find("fstream") != std::string::npos;
}

void Semantic::visitExpr(Node& n) {
    const std::string& k = n.kind;
    if (k == "Ident") {
        useIdent(n, true);
    } else if (k == "Literal" || k == "This" || k == "Typeid" || k == "Empty") {
    } else if (k == "Assign") {
        if (n.kids.size() < 2) return;
        visitExpr(n.kids[1]);
        Node& lhs = n.kids[0];
        if (lhs.kind == "Ident") {
            if (n.name == "=") {
                int idx = lookup(lhs.name);
                if (idx < 0) useIdent(lhs, false);  // records the unresolved name
            } else {
                useIdent(lhs, true);
            }
            markAssigned(lhs);
        } else {
            visitExpr(lhs);
        }
    } else if (k == "Unary") {
        if (n.kids.empty()) return;
        Node& op = n.kids[0];
        if (n.name == "&" && op.kind == "Ident") {
            useIdent(op, false);
            markAssigned(op);
        } else if ((n.name == "++" || n.name == "--") && op.kind == "Ident") {
            useIdent(op, true);
            markAssigned(op);
        } else {
            visitExpr(op);
        }
    } else if (k == "Binary" && n.name == ">>" && n.kids.size() == 2 && isInputStream(n.kids[0])) {
        visitExpr(n.kids[0]);
        if (n.kids[1].kind == "Ident") {
            useIdent(n.kids[1], false);
            markAssigned(n.kids[1]);
        } else {
            visitExpr(n.kids[1]);
        }
    } else if (k == "Call") {
        if (n.kids.empty()) return;
        Node& callee = n.kids[0];
        CallSite cs;
        cs.callee = n.name;
        cs.function = function_;
        cs.line = n.line;
        cs.col = n.col;
        cs.argc = (int)n.kids.size() - 1;
        if (callee.kind == "Ident") {
            int idx = lookup(callee.name);
            if (idx < 0) idx = lookup(baseOf(callee.name));
            if (idx >= 0) {
                symbols_[idx].uses++;
                if (!symbols_[idx].firstUse) symbols_[idx].firstUse = callee.line;
                cs.resolved = true;
            } else {
                Unresolved u;
                u.name = callee.name;
                u.function = function_;
                u.line = callee.line;
                u.col = callee.col;
                u.isCall = true;
                u.inMethod = inMethod_;
                unresolved_.push_back(u);
            }
        } else {
            if (callee.kind == "Member") {
                cs.member = true;
                if (!callee.kids.empty() && callee.kids[0].kind == "Ident")
                    cs.object = callee.kids[0].name;
            }
            visitExpr(callee);
        }
        calls_.push_back(cs);
        for (size_t i = 1; i < n.kids.size(); ++i) {
            Node& a = n.kids[i];
            if (a.kind == "Ident") {
                argCallee_ = n.name;
                argIndex_ = (int)i - 1;
                useIdent(a, true);
                argCallee_.clear();
                argIndex_ = -1;
            } else {
                visitExpr(a);
            }
        }
    } else if (k == "Sizeof") {
        sizeofDepth_++;
        for (Node& c : n.kids) visitExpr(c);
        sizeofDepth_--;
    } else if (k == "Lambda") {
        std::string saved = function_;
        pushScope();
        for (Node& c : n.kids) {
            if (c.kind == "Params") {
                for (Node& p : c.kids) {
                    if (p.name.empty()) continue;
                    Symbol s;
                    s.name = p.name;
                    s.kind = "parameter";
                    s.type = p.type;
                    s.scope = "param";
                    s.function = function_;
                    s.line = p.line;
                    s.initialized = true;
                    s.assignedSoFar = true;
                    declare(s);
                }
            } else if (c.kind == "Block") {
                visitStmt(c);
                c.set("always_returns", alwaysReturns(c) ? "1" : "0");
            }
        }
        popScope();
        function_ = saved;
    } else if (k == "Block") {
        visitStmt(n);
    } else if (k == "Member") {
        if (!n.kids.empty()) visitExpr(n.kids[0]);
    } else {
        for (Node& c : n.kids) visitExpr(c);
    }
}

bool Semantic::containsBreak(const Node& s, bool nestedLoop) const {
    if (s.kind == "Break") return !nestedLoop;
    if (s.kind == "Lambda") return false;
    bool nested = nestedLoop || s.kind == "While" || s.kind == "For" || s.kind == "DoWhile" ||
                  s.kind == "ForRange" || s.kind == "Switch";
    for (const Node& c : s.kids)
        if (containsBreak(c, nested)) return true;
    return false;
}

bool Semantic::alwaysReturns(const Node& s) const {
    const std::string& k = s.kind;
    if (k == "Return") return true;
    if (k == "ExprStmt" && !s.kids.empty()) {
        const Node& e = s.kids[0];
        if (e.kind == "Throw") return true;
        if (e.kind == "Call" && kNoReturnCalls.count(e.name)) return true;
        return false;
    }
    if (k == "Block") {
        for (const Node& c : s.kids)
            if (alwaysReturns(c)) return true;
        return false;
    }
    if (k == "If") return s.kids.size() == 3 && alwaysReturns(s.kids[1]) && alwaysReturns(s.kids[2]);
    if (k == "While") {
        return s.kids.size() == 2 && isLiteralTrue(s.kids[0]) && !containsBreak(s.kids[1], false);
    }
    if (k == "For") {
        if (s.kids.size() != 4) return false;
        bool infinite = s.kids[1].kind == "Empty" || isLiteralTrue(s.kids[1]);
        return infinite && !containsBreak(s.kids[3], false);
    }
    if (k == "DoWhile") {
        if (s.kids.size() != 2) return false;
        if (alwaysReturns(s.kids[0])) return true;
        return isLiteralTrue(s.kids[1]) && !containsBreak(s.kids[0], false);
    }
    if (k == "Switch") {
        if (s.kids.size() != 2 || s.kids[1].kind != "Block") return false;
        const Node& body = s.kids[1];
        bool hasDefault = false;
        for (const Node& c : body.kids)
            if (c.kind == "Default") hasDefault = true;
        if (!hasDefault || containsBreak(body, false) || body.kids.empty()) return false;
        return alwaysReturns(body.kids.back());
    }
    if (k == "Try") {
        if (s.kids.empty() || !alwaysReturns(s.kids[0])) return false;
        for (size_t i = 1; i < s.kids.size(); ++i) {
            const Node& c = s.kids[i];
            if (c.kids.empty() || !alwaysReturns(c.kids.back())) return false;
        }
        return true;
    }
    return false;
}

}  // namespace cl
