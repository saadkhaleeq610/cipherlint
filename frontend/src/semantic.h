// CipherLint C++ front-end -- semantic analysis: per-file symbol table.
//
// Walks the AST with a stack of lexical scopes and records, for every
// declaration, its kind, type, scope, initialisation state and uses. It also
// produces:
//   * uses of local scalar variables before any assignment (uninitialised),
//   * references that cannot be resolved inside this file (these are either
//     cross-file references -- resolved later by the Python graph builder --
//     or truly undeclared names),
//   * a call-site summary, and
//   * an "always_returns" attribute on every function definition.
#pragma once
#include <string>
#include <unordered_map>
#include <vector>

#include "ast.h"

namespace cl {

struct Symbol {
    std::string name, kind, type, scope, function;
    int line = 0, col = 0;
    int pointer = 0;
    bool isArray = false, isExtern = false, isStatic = false, isConst = false;
    bool isDefinition = false, initialized = false, scalar = false, isMethod = false;
    bool isReference = false;
    std::string arraySize;
    std::string initLiteral;  // kind of literal initialiser: string/int/...
    std::string initValue;
    int paramCount = -1;
    int uses = 0, firstUse = 0, assigns = 0;
    // analysis state
    bool trackUninit = false, assignedSoFar = false, uninitReported = false;
};

struct UninitUse {
    std::string name, function, callee;
    int line = 0, col = 0, declLine = 0, argIndex = -1;
};

struct Unresolved {
    std::string name, function;
    int line = 0, col = 0;
    bool isCall = false, inMethod = false;
};

struct CallSite {
    std::string callee, function, object;
    int line = 0, col = 0, argc = 0;
    bool member = false, resolved = false;
};

class Semantic {
public:
    explicit Semantic(Node& tu) : tu_(tu) {}
    void run();

    const std::vector<Symbol>& symbols() const { return symbols_; }
    const std::vector<UninitUse>& uninitialized() const { return uninit_; }
    const std::vector<Unresolved>& unresolved() const { return unresolved_; }
    const std::vector<CallSite>& calls() const { return calls_; }

private:
    Node& tu_;
    std::vector<Symbol> symbols_;
    std::vector<UninitUse> uninit_;
    std::vector<Unresolved> unresolved_;
    std::vector<CallSite> calls_;
    std::vector<std::unordered_map<std::string, int>> scopes_;
    std::unordered_map<std::string, std::vector<std::string>> recordMembers_;
    std::string function_;
    bool inMethod_ = false;
    int sizeofDepth_ = 0;
    // context for an identifier that is a direct call argument
    std::string argCallee_;
    int argIndex_ = -1;

    int declare(Symbol s);
    int lookup(const std::string& name) const;
    void pushScope() { scopes_.emplace_back(); }
    void popScope() { scopes_.pop_back(); }

    void predeclare(Node& container, const std::string& ns);
    void declareRecord(Node& rec, const std::string& scopeName);
    void declareVar(Node& v, const std::string& scope);
    void visitTop(Node& container);
    void visitRecord(Node& rec);
    void visitFunction(Node& fn);
    void visitStmt(Node& n);
    void visitVarDecl(Node& v);
    void visitExpr(Node& n);
    void useIdent(Node& id, bool read);
    void markAssigned(Node& target);
    bool isInputStream(Node& n);
    bool alwaysReturns(const Node& s) const;
    bool containsBreak(const Node& s, bool nestedLoop) const;
};

}  // namespace cl
