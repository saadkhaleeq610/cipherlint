// CipherLint C++ front-end -- token definitions.
#pragma once
#include <string>

namespace cl {

enum class TokKind {
    Keyword,
    Identifier,
    Integer,
    Float,
    String,
    Char,
    Operator,
    Punct,
    Preproc,  // a whole preprocessor directive line, e.g. "#include <stdio.h>"
    End
};

const char* tokKindName(TokKind k);

struct Token {
    TokKind kind = TokKind::End;
    std::string text;      // exact spelling (string/char literals keep their quotes)
    int line = 0;          // 1-based start line
    int col = 0;           // 1-based start column (bytes)
    int endLine = 0;       // line of the last character
    int endCol = 0;        // column one past the last character (exclusive)
    bool spaceBefore = false;  // whitespace/comment preceded this token
};

}  // namespace cl
