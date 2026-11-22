// CipherLint C++ front-end -- JSON writer implementation.
#include "json.h"

#include <cstdio>

namespace cl {

static int utf8SequenceLength(const std::string& s, size_t i) {
    unsigned char c = (unsigned char)s[i];
    int len = 0;
    if (c < 0x80) return 1;
    if ((c & 0xE0) == 0xC0) len = 2;
    else if ((c & 0xF0) == 0xE0) len = 3;
    else if ((c & 0xF8) == 0xF0) len = 4;
    else return 0;
    if (i + len > s.size()) return 0;
    for (int k = 1; k < len; ++k) {
        if (((unsigned char)s[i + k] & 0xC0) != 0x80) return 0;
    }
    if (len == 2 && c < 0xC2) return 0;  // overlong
    return len;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (size_t i = 0; i < s.size();) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x80) {
            int len = utf8SequenceLength(s, i);
            if (len == 0) {
                out += "\\ufffd";
                ++i;
            } else {
                out.append(s, i, len);
                i += len;
            }
            continue;
        }
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
        ++i;
    }
    return out;
}

void JsonWriter::newline() {
    if (!pretty_) return;
    out_ << '\n';
    for (size_t i = 0; i < counts_.size(); ++i) out_ << "  ";
}

void JsonWriter::separator() {
    if (afterKey_) {
        afterKey_ = false;
        return;
    }
    if (!counts_.empty()) {
        if (counts_.back() > 0) out_ << ',';
        counts_.back()++;
        newline();
    }
}

void JsonWriter::beginObject() {
    separator();
    out_ << '{';
    counts_.push_back(0);
}

void JsonWriter::endObject() {
    int n = counts_.back();
    counts_.pop_back();
    if (n > 0) newline();
    out_ << '}';
}

void JsonWriter::beginArray() {
    separator();
    out_ << '[';
    counts_.push_back(0);
}

void JsonWriter::endArray() {
    int n = counts_.back();
    counts_.pop_back();
    if (n > 0) newline();
    out_ << ']';
}

void JsonWriter::key(const std::string& k) {
    separator();
    out_ << '"' << jsonEscape(k) << "\":";
    if (pretty_) out_ << ' ';
    afterKey_ = true;
}

void JsonWriter::value(const std::string& v) {
    separator();
    out_ << '"' << jsonEscape(v) << '"';
}

void JsonWriter::value(long long v) {
    separator();
    out_ << v;
}

void JsonWriter::value(bool v) {
    separator();
    out_ << (v ? "true" : "false");
}

void JsonWriter::null() {
    separator();
    out_ << "null";
}

}  // namespace cl
