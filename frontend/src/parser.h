// CipherLint C++ front-end -- recursive-descent parser.
//
// Grammar (core subset from the proposal, section 5.3):
//   program    ::= { declaration | function }
//   function   ::= type ID "(" [ params ] ")" block
//   block      ::= "{" { statement } "}"
//   statement  ::= declaration | assignment ";" | call ";" | if_stmt | while_stmt
//                | for_stmt | return_stmt | block
//   if_stmt    ::= "if" "(" expr ")" statement [ "else" statement ]
//   while_stmt ::= "while" "(" expr ")" statement
//   expr       ::= term { ( "+" | "-" | "==" | "<" | "&&" | "||" ) term }
//
// The implementation accepts a pragmatic superset (all C operators with their
// usual precedence, structs/classes, namespaces, templates headers, lambdas,
// switch/do/for-range, ...) so that real-world projects can be scanned. Any
// construct it cannot handle is reported as a diagnostic and skipped using
// panic-mode error recovery; parsing then continues with the next
// declaration or statement.
#pragma once
#include <set>
#include <string>
#include <vector>

#include "ast.h"
#include "lexer.h"
#include "token.h"

namespace cl {

class Parser {
public:
    explicit Parser(const std::vector<Token>& tokens);

    Node parseTranslationUnit();
    const std::vector<Diagnostic>& errors() const { return errors_; }
    // True if the file used constructs beyond the core C subset
    // (classes, templates, namespaces, ...).
    bool usesAdvancedCpp() const { return advanced_; }

private:
    enum class Ctx { Global, Member, Local, Param };

    struct ParseError {
        std::string message;
        int line;
        int col;
    };

    struct DeclSpec {
        std::string type;
        bool ok = false;
        bool isStatic = false, isExtern = false, isInline = false, isVirtual = false;
        bool isConstexpr = false, isTypedef = false, isFriend = false, isConst = false;
        bool isExplicit = false;
        bool hasRecordDef = false;
        std::string ctorName;  // "Foo::Foo", "Foo::~Foo", "Foo::operator=" ...
        int ctorLine = 0, ctorCol = 0;
    };

    struct Declarator {
        std::string name;
        std::string ptrSuffix;  // "*", "**", "&", ...
        int pointer = 0;
        bool reference = false;
        bool isArray = false;
        bool isFunction = false;
        bool funcPtr = false;
        bool variadic = false;
        std::string arraySize;
        std::string arrayDims;  // all dimensions, ';'-separated
        Node params{"Params"};
        std::vector<std::string> bindings;
        int line = 0, col = 0;
    };

    struct DepthGuard {
        Parser& p;
        explicit DepthGuard(Parser& parser);
        ~DepthGuard() { --p.depth_; }
    };

    std::vector<Token> code_;        // tokens without preprocessor directives
    std::vector<Token> directives_;  // preprocessor directive tokens
    size_t p_ = 0;
    int depth_ = 0;
    std::vector<Diagnostic> errors_;
    std::set<std::string> typeNames_;
    std::set<std::string> macroNames_;  // names #define'd in this file
    std::vector<std::string> classStack_;
    std::string templateParams_;
    bool advanced_ = false;

    // ---- token helpers ----
    const Token& cur() const { return code_[p_]; }
    const Token& at(size_t k) const;
    bool atEnd() const { return code_[p_].kind == TokKind::End; }
    bool is(const char* s) const;
    bool isAt(size_t k, const char* s) const;
    bool isIdent() const { return cur().kind == TokKind::Identifier; }
    bool isIdentAt(size_t k) const { return at(k).kind == TokKind::Identifier; }
    void advance() {
        if (!atEnd()) ++p_;
    }
    bool accept(const char* s);
    void expect(const char* s, const char* context = nullptr);
    [[noreturn]] void fail(const std::string& message);
    void begin(Node& n) const;
    void finish(Node& n) const;
    std::string textRange(size_t from, size_t to) const;
    void skipBalanced(const char* open, const char* close);
    bool skipAttributes();
    size_t findMatching(size_t openIndex) const;
    bool isKnownType(const std::string& name) const;

    // ---- declarations ----
    void parseExternal(std::vector<Node>& out, Ctx ctx);
    void parseExternalInner(std::vector<Node>& out, Ctx ctx);
    void recover(size_t start);
    Node parseDirective(const Token& tok);
    void parseNamespace(std::vector<Node>& out);
    void parseUsing(std::vector<Node>& out);
    void parseTemplateHeader();
    bool tryMacroInvocation(std::vector<Node>& out);
    void parseDeclaration(std::vector<Node>& out, Ctx ctx);
    DeclSpec parseDeclSpecifiers(std::vector<Node>* out, Ctx ctx);
    std::string parseElaboratedType(std::vector<Node>* out, DeclSpec& spec);
    Node parseRecordBody(const std::string& keyword, const std::string& name, int line, int col);
    Node parseEnumBody(const std::string& name, int line, int col);
    std::string parseQualifiedName(bool typeContext);
    std::string parseOperatorName();
    bool tryTemplateArgs(bool typeContext, std::string& out);
    Declarator parseDeclarator(Ctx ctx, bool abstractOk);
    bool looksLikeParams(Ctx ctx) const;
    void parseParams(Node& params, bool& variadic);
    Node makeVarDecl(const DeclSpec& s, const Declarator& d, Ctx ctx) const;
    void parseInitializer(Node& var);
    void buildFunction(std::vector<Node>& out, const DeclSpec& s, Declarator& d, Ctx ctx,
                       bool special);
    void parseFunctionTail(Node& fn);
    std::string parseTypeId();

    // ---- statements ----
    Node parseBlock();
    void parseStatementInto(std::vector<Node>& out);
    Node parseStatement();
    Node parseIf();
    Node parseFor();
    Node parseTry();
    Node parseSimpleDeclaration();
    Node parseConditionClause();
    bool isDeclarationStart();
    bool looksLikeCast();
    bool looksLikeTypeInParens();

    // ---- expressions ----
    Node parseExpression();
    Node parseAssignment();
    Node parseConditional();
    Node parseBinary(int minPrec);
    Node parseUnary();
    Node parsePostfix(Node expr);
    Node parsePrimary();
    Node parseStringLiteral();
    Node parseInitList();
    Node parseLambda();
    Node parseNew();
    void parseArgs(Node& call, const char* close);
};

}  // namespace cl
