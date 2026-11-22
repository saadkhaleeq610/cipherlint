#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <vector>

#include "shapes.hpp"

namespace {
struct Point {
    int x, y;
};

int manhattan(const Point& a, const Point& b) {
    auto d = [](int v) { return v < 0 ? -v : v; };
    return d(a.x - b.x) + d(a.y - b.y);
}
}  // namespace

int main() {
    geo::ShapeList shapes;
    shapes.push_back(std::make_unique<geo::Circle>(2.0));
    shapes.emplace_back(new geo::Circle(1.5));
    std::sort(shapes.begin(), shapes.end(),
              [](const std::unique_ptr<geo::Shape>& a, const std::unique_ptr<geo::Shape>& b) {
                  return *a < *b;
              });
    std::map<std::string, std::vector<int>> groups{{"odd", {1, 3}}, {"even", {2, 4}}};
    for (const auto& [key, values] : groups) {
        int sum = 0;
        for (int v : values) sum += v;
        std::printf("%s=%d\n", key.c_str(), sum);
    }
    geo::detail::Fixed<int, 4> fixed{};
    fixed[0] = static_cast<int>(geo::total_area(shapes));
    std::tuple<int, double> t = std::make_tuple(1, 2.5);
    std::function<int(int)> twice = [&](int v) -> int { return v * 2 + std::get<0>(t); };
    Point a{1, 2}, b{4, 6};
    const geo::Kind kind = geo::Kind::Circle;
    std::printf("%d %d %d %d\n", manhattan(a, b), twice(fixed[0]), fixed.size(),
                static_cast<int>(kind));
    unsigned long long mask = 0xFFull << 4;
    std::printf("%llu %s\n", mask, sizeof(Point) > 4 ? "big" : "small");
    return 0;
}
