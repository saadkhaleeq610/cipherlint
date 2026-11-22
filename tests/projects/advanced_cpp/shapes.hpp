// Modern C++ constructs: the parser must accept all of this without errors.
#pragma once
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace geo {
namespace detail {
template <typename T, int N = 3>
struct Fixed {
    T data[N];
    constexpr int size() const noexcept { return N; }
    T& operator[](int i) { return data[i]; }
};
}  // namespace detail

enum class Kind : unsigned char { Circle = 1, Square, Triangle };

class Shape {
public:
    explicit Shape(std::string name) : name_(std::move(name)), id_{next_id()} {}
    virtual ~Shape() = default;
    virtual double area() const = 0;
    const std::string& name() const { return name_; }
    bool operator<(const Shape& other) const { return area() < other.area(); }
    static int next_id() {
        static int counter = 0;
        return ++counter;
    }

protected:
    std::string name_;
    int id_;
};

class Circle final : public Shape {
public:
    Circle(double r) : Shape("circle"), r_(r) {}
    double area() const override { return 3.14159 * r_ * r_; }

private:
    double r_ = 0.0;
};

template <typename Container>
auto total_area(const Container& shapes) -> double {
    double sum = 0;
    for (const auto& s : shapes) {
        sum += s->area();
    }
    return sum;
}

using ShapeList = std::vector<std::unique_ptr<Shape>>;
}  // namespace geo
