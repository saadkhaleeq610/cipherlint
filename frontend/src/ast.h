// CipherLint C++ front-end -- abstract syntax tree.
//
// A single generic node type keeps the JSON bridge simple: every node has a
// kind, optional name/type/value strings, a source span, string attributes
// and ordered children. The meaning of the children per kind is documented in
// docs/IR_SCHEMA.md.
#pragma once
#include <map>
#include <string>
#include <vector>

namespace cl {

struct Node {
    std::string kind;
    std::string name;
    std::string type;
    std::string value;
    int line = 0, col = 0, endLine = 0, endCol = 0;
    std::map<std::string, std::string> attrs;
    std::vector<Node> kids;

    Node() = default;
    explicit Node(std::string k) : kind(std::move(k)) {}

    bool is(const char* k) const { return kind == k; }
    bool has(const std::string& key) const { return attrs.count(key) != 0; }
    std::string attr(const std::string& key) const {
        auto it = attrs.find(key);
        return it == attrs.end() ? std::string() : it->second;
    }
    void set(const std::string& key, const std::string& v) { attrs[key] = v; }
    void flag(const std::string& key) { attrs[key] = "1"; }
};

}  // namespace cl
