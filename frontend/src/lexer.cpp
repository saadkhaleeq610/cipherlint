// CipherLint C++ front-end -- lexical analyser implementation.
//
// The lexer turns raw C/C++ source into a flat token stream. Every token
// carries its line/column span so later phases (and the Safe-Fix transpiler)
// can map findings and edits back to exact source positions.
#include "lexer.h"

#include <cctype>
#include <unordered_set>

namespace cl {

const char* tokKindName(TokKind k) {
    switch (k) {
        case TokKind::Keyword: return "KEYWORD";
        case TokKind::Identifier: return "IDENT";
        case TokKind::Integer: return "INT";
        case TokKind::Float: return "FLOAT";
        case TokKind::String: return "STRING";
        case TokKind::Char: return "CHAR";
        case TokKind::Operator: return "OP";
        case TokKind::Punct: return "PUNCT";
        case TokKind::Preproc: return "PREPROC";
        case TokKind::End: return "EOF";
    }
    return "?";
}

static const std::unordered_set<std::string>& keywordSet() {
    static const std::unordered_set<std::string> kw = {
        // C
        "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else",
        "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long", "register",
        "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch",
        "typedef", "union", "unsigned", "void", "volatile", "while", "_Bool",
        // C++
        "alignas", "alignof", "bool", "catch", "char8_t", "char16_t", "char32_t", "class",
        "concept", "consteval", "constexpr", "constinit", "const_cast", "decltype", "delete",
        "dynamic_cast", "explicit", "export", "false", "friend", "mutable", "namespace", "new",
        "noexcept", "nullptr", "operator", "private", "protected", "public", "reinterpret_cast",
        "requires", "static_assert", "static_cast", "template", "this", "thread_local", "throw",
        "true", "try", "typeid", "typename", "using", "virtual", "wchar_t", "co_await",
        "co_return", "co_yield"};
    return kw;
}

bool Lexer::isKeyword(const std::string& word) { return keywordSet().count(word) != 0; }

Lexer::Lexer(const std::string& source) : src_(source) {
    // Skip a UTF-8 byte-order mark.
    if (src_.size() >= 3 && (unsigned char)src_[0] == 0xEF && (unsigned char)src_[1] == 0xBB &&
        (unsigned char)src_[2] == 0xBF) {
        pos_ = 3;
    }
}

char Lexer::peek(size_t offset) const {
    size_t p = pos_ + offset;
    return p < src_.size() ? src_[p] : '\0';
}

char Lexer::advance() {
    char c = src_[pos_++];
    if (c == '\n') {
        ++line_;
        col_ = 1;
        atLineStart_ = true;
    } else {
        ++col_;
    }
    return c;
}

void Lexer::skipLineSplices() {
    while (peek() == '\\' && (peek(1) == '\n' || (peek(1) == '\r' && peek(2) == '\n'))) {
        advance();
        if (peek() == '\r') advance();
        advance();
    }
}

bool Lexer::skipTrivia() {
    bool skipped = false;
    while (!eof()) {
        char c = peek();
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v') {
            advance();
            skipped = true;
        } else if (c == '\\' && (peek(1) == '\n' || (peek(1) == '\r' && peek(2) == '\n'))) {
            skipLineSplices();
            skipped = true;
        } else if (c == '/' && peek(1) == '/') {
            while (!eof() && peek() != '\n') advance();
            skipped = true;
        } else if (c == '/' && peek(1) == '*') {
            int startLine = line_, startCol = col_;
            advance();
            advance();
            bool closed = false;
            while (!eof()) {
                if (peek() == '*' && peek(1) == '/') {
                    advance();
                    advance();
                    closed = true;
                    break;
                }
                advance();
            }
            if (!closed) errors_.push_back({startLine, startCol, "unterminated block comment"});
            skipped = true;
        } else {
            break;
        }
    }
    return skipped;
}

Token Lexer::makeToken(TokKind kind, size_t start, int line, int col) const {
    Token t;
    t.kind = kind;
    t.text = src_.substr(start, pos_ - start);
    t.line = line;
    t.col = col;
    t.endLine = line_;
    t.endCol = col_;
    return t;
}

std::vector<Token> Lexer::tokenize() {
    std::vector<Token> out;
    while (true) {
        bool space = skipTrivia();
        if (eof()) break;
        char c = peek();
        Token tok;
        if (c == '#' && atLineStart_) {
            tok = lexPreprocessor();
        } else if (std::isalpha((unsigned char)c) || c == '_' || c == '$' ||
                   (unsigned char)c >= 0x80) {
            tok = lexIdentifierOrKeyword();
        } else if (std::isdigit((unsigned char)c) ||
                   (c == '.' && std::isdigit((unsigned char)peek(1)))) {
            tok = lexNumber();
        } else if (c == '"' || c == '\'') {
            size_t start = pos_;
            int line = line_, col = col_;
            tok = lexQuoted(c, start, line, col);
        } else {
            tok = lexOperator();
        }
        tok.spaceBefore = space;
        atLineStart_ = false;
        out.push_back(tok);
    }
    Token end;
    end.kind = TokKind::End;
    end.line = line_;
    end.col = col_;
    end.endLine = line_;
    end.endCol = col_;
    out.push_back(end);
    return out;
}

Token Lexer::lexPreprocessor() {
    size_t start = pos_;
    int line = line_, col = col_;
    std::string text;
    while (!eof()) {
        char c = peek();
        if (c == '\n') break;
        if (c == '\\' && (peek(1) == '\n' || (peek(1) == '\r' && peek(2) == '\n'))) {
            skipLineSplices();
            text += ' ';
            continue;
        }
        if (c == '/' && peek(1) == '/') {
            while (!eof() && peek() != '\n') advance();
            break;
        }
        if (c == '/' && peek(1) == '*') {
            advance();
            advance();
            while (!eof() && !(peek() == '*' && peek(1) == '/')) advance();
            if (!eof()) {
                advance();
                advance();
            }
            text += ' ';
            continue;
        }
        if (c == '"' || c == '\'') {
            char q = advance();
            text += q;
            while (!eof() && peek() != q && peek() != '\n') {
                if (peek() == '\\' && pos_ + 1 < src_.size()) text += advance();
                text += advance();
            }
            if (!eof() && peek() == q) text += advance();
            continue;
        }
        if (c == '\r') {
            advance();
            continue;
        }
        text += advance();
    }
    // Trim trailing whitespace.
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.pop_back();
    Token t = makeToken(TokKind::Preproc, start, line, col);
    t.text = text;
    return t;
}

Token Lexer::lexIdentifierOrKeyword() {
    size_t start = pos_;
    int line = line_, col = col_;
    while (!eof()) {
        char c = peek();
        if (std::isalnum((unsigned char)c) || c == '_' || c == '$' || (unsigned char)c >= 0x80) {
            advance();
        } else {
            break;
        }
    }
    std::string word = src_.substr(start, pos_ - start);
    // Encoding prefixes: L"..", u8"..", R"(..)" and friends.
    if (peek() == '"' || peek() == '\'') {
        if (word == "R" || word == "LR" || word == "uR" || word == "UR" || word == "u8R") {
            if (peek() == '"') return lexRawString(start, line, col);
        }
        if (word == "L" || word == "u" || word == "U" || word == "u8") {
            return lexQuoted(peek(), start, line, col);
        }
    }
    Token t = makeToken(isKeyword(word) ? TokKind::Keyword : TokKind::Identifier, start, line, col);
    return t;
}

Token Lexer::lexNumber() {
    size_t start = pos_;
    int line = line_, col = col_;
    bool hex = (peek() == '0' && (peek(1) == 'x' || peek(1) == 'X'));
    bool isFloat = false;
    while (!eof()) {
        char c = peek();
        char prev = pos_ > start ? src_[pos_ - 1] : '\0';
        if (std::isalnum((unsigned char)c) || c == '_') {
            if (!hex && (c == 'e' || c == 'E')) isFloat = true;
            if (hex && (c == 'p' || c == 'P')) isFloat = true;
            advance();
        } else if (c == '.') {
            isFloat = true;
            advance();
        } else if (c == '\'' && std::isxdigit((unsigned char)prev) &&
                   std::isalnum((unsigned char)peek(1))) {
            advance();  // C++14 digit separator
        } else if ((c == '+' || c == '-') &&
                   ((!hex && (prev == 'e' || prev == 'E')) || (hex && (prev == 'p' || prev == 'P')))) {
            advance();
        } else {
            break;
        }
    }
    return makeToken(isFloat ? TokKind::Float : TokKind::Integer, start, line, col);
}

Token Lexer::lexQuoted(char quote, size_t start, int line, int col) {
    advance();  // opening quote
    bool closed = false;
    while (!eof()) {
        char c = peek();
        if (c == '\\') {
            advance();
            if (!eof()) advance();
            continue;
        }
        if (c == '\n') break;
        advance();
        if (c == quote) {
            closed = true;
            break;
        }
    }
    if (!closed) {
        errors_.push_back({line, col, quote == '"' ? "unterminated string literal"
                                                   : "unterminated character literal"});
    }
    return makeToken(quote == '"' ? TokKind::String : TokKind::Char, start, line, col);
}

Token Lexer::lexRawString(size_t start, int line, int col) {
    advance();  // opening quote
    std::string delim;
    while (!eof() && peek() != '(' && peek() != '\n' && delim.size() < 16) delim += advance();
    if (peek() != '(') {
        errors_.push_back({line, col, "malformed raw string literal"});
        return makeToken(TokKind::String, start, line, col);
    }
    advance();
    std::string terminator = ")" + delim + "\"";
    bool closed = false;
    while (!eof()) {
        if (src_.compare(pos_, terminator.size(), terminator) == 0) {
            for (size_t i = 0; i < terminator.size(); ++i) advance();
            closed = true;
            break;
        }
        advance();
    }
    if (!closed) errors_.push_back({line, col, "unterminated raw string literal"});
    return makeToken(TokKind::String, start, line, col);
}

Token Lexer::lexOperator() {
    static const char* ops[] = {">>=", "<<=", "<=>", "...", "->*", "::", "->", "++", "--", "<<",
                                ">>",  "<=",  ">=",  "==",  "!=",  "&&", "||", "+=", "-=", "*=",
                                "/=",  "%=",  "&=",  "|=",  "^=",  ".*", "##"};
    size_t start = pos_;
    int line = line_, col = col_;
    for (const char* op : ops) {
        size_t n = std::char_traits<char>::length(op);
        if (src_.compare(pos_, n, op) == 0) {
            for (size_t i = 0; i < n; ++i) advance();
            return makeToken(TokKind::Operator, start, line, col);
        }
    }
    char c = advance();
    TokKind kind = TokKind::Operator;
    switch (c) {
        case '(': case ')': case '[': case ']': case '{': case '}': case ';': case ',':
            kind = TokKind::Punct;
            break;
        case '+': case '-': case '*': case '/': case '%': case '=': case '<': case '>':
        case '!': case '&': case '|': case '^': case '~': case '?': case ':': case '.':
        case '#': case '@': case '\\': case '`':
            kind = TokKind::Operator;
            break;
        default:
            errors_.push_back({line, col, std::string("stray character '") + c + "' in program"});
            kind = TokKind::Operator;
    }
    return makeToken(kind, start, line, col);
}

}  // namespace cl
