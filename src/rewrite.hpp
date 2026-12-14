#pragma once

#include "parse.hpp"

#include <map>
#include <random>
#include <string>
#include <unordered_set>

namespace cp::detail {

std::string hex(std::uint64_t value);

// A single coordinate system lets outer control-flow rewrites compose with
// edits to names, literals and nested statements without reparsing fragments.
class Rewrite {
public:
    Rewrite(Syntax& syntax, const Options& options);
    std::string render(Span span) const;
    void replace(Span span, std::string replacement);
    std::string name();
    std::uint64_t random() { return random_(); }

    Syntax& syntax;
    Result result;

private:
    struct Change {
        unsigned end;
        std::string text;
    };
    std::map<unsigned, Change> edits_;
    std::size_t projected_size_;
    std::unordered_set<std::string> reserved_;
    std::mt19937_64 random_;
};

void transform_flow(Rewrite& edits, unsigned depth);
void flatten_regions(Rewrite& edits, unsigned depth);
void reorder_functions(Rewrite& edits);

}  // namespace cp::detail
