#pragma once

#include "rewrite.hpp"

#include <optional>

namespace cp::detail {

// One dispatcher per eligible region. Routing changes the representation of
// the destination only. User code appears exactly once in the action cases.
class Dispatcher {
public:
    struct Layout {
        bool closed;
        std::size_t newlines;
        bool crlf;
        std::optional<std::size_t> first_return;
    };

    Dispatcher(Rewrite& edits, std::size_t actions, unsigned depth);

    std::string destination(std::size_t action) const;
    std::string finish() const;
    void edge(std::size_t from, const std::string& action, const std::string& next,
              bool run_body = false);
    void terminal(std::size_t from, const std::string& action);
    std::string emit(std::size_t entry, const std::string& body, const Layout* layout = nullptr);

    static std::string branch(Rewrite& edits, unsigned depth, const std::string& condition,
                              const std::string& yes, const std::string& no, bool has_break);

private:
    struct Layer {
        unsigned bit;
        unsigned left;
        unsigned right;
    };

    Rewrite& edits_;
    std::string state_, offset_, ticket_;
    std::vector<unsigned> actions_;
    std::vector<Layer> layers_;
    std::vector<std::string> cases_;

    unsigned root() const { return layers_.empty() ? 0 : layers_.front().left; }
    std::string selector() const;
    std::string route(std::vector<std::size_t>* boundaries = nullptr);
};

}  // namespace cp::detail
