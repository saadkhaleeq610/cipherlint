// CipherLint C++ front-end -- lexical analyser.
#pragma once
#include <string>
#include <vector>

#include "token.h"

namespace cl {

struct Diagnostic {
    int line = 0;
    int col = 0;
    std::string message;
};

class Lexer {
public:
    explicit Lexer(const std::string& source);

    // Scans the whole buffer. The returned vector always ends with an End token.
    std::vector<Token> tokenize();
    const std::vector<Diagnostic>& errors() const { return errors_; }

    static bool isKeyword(const std::string& word);

private:
    const std::string& src_;
    size_t pos_ = 0;
    int line_ = 1;
    int col_ = 1;
    bool atLineStart_ = true;
    std::vector<Diagnostic> errors_;

    char peek(size_t offset = 0) const;
    char advance();
    bool eof() const { return pos_ >= src_.size(); }
    // Skips whitespace and comments; returns true if anything was skipped.
    bool skipTrivia();
    void skipLineSplices();

    Token makeToken(TokKind kind, size_t start, int line, int col) const;
    Token lexPreprocessor();
    Token lexIdentifierOrKeyword();
    Token lexNumber();
    Token lexQuoted(char quote, size_t start, int line, int col);
    Token lexRawString(size_t start, int line, int col);
    Token lexOperator();
};

}  // namespace cl
