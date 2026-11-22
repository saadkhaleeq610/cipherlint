// CipherLint C++ front-end -- minimal streaming JSON writer (the "JSON bridge").
#pragma once
#include <ostream>
#include <string>
#include <vector>

namespace cl {

// Escapes a string for JSON. Invalid UTF-8 byte sequences are replaced by
// U+FFFD so the Python side can always decode the output.
std::string jsonEscape(const std::string& s);

class JsonWriter {
public:
    explicit JsonWriter(std::ostream& out, bool pretty = false) : out_(out), pretty_(pretty) {}

    void beginObject();
    void endObject();
    void beginArray();
    void endArray();
    void key(const std::string& k);
    void value(const std::string& v);
    void value(const char* v) { value(std::string(v)); }
    void value(long long v);
    void value(int v) { value((long long)v); }
    void value(bool v);
    void null();

    // Convenience: key + value.
    template <typename T>
    void field(const std::string& k, const T& v) {
        key(k);
        value(v);
    }

private:
    std::ostream& out_;
    bool pretty_;
    // For each open container: number of elements written so far.
    std::vector<int> counts_;
    bool afterKey_ = false;

    void separator();
    void newline();
};

}  // namespace cl
