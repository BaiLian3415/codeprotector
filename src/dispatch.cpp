#include "dispatch.hpp"

#include <algorithm>
#include <stdexcept>
#include <unordered_set>

namespace cp::detail {
namespace {

std::string number(unsigned n) {
    return n ? "0x" + hex(n) + "u" : "0u";
}

template<class T>
void permute(Rewrite& edits, std::vector<T>& values) {
    for (auto i = values.size(); i > 1; --i) {
        std::swap(values[i - 1], values[edits.random() % i]);
    }
}

}  // namespace

Dispatcher::Dispatcher(Rewrite& edits, std::size_t actions, unsigned depth)
    : edits_(edits), state_(edits.name()) {
    if (!actions || depth > max_cfg_depth) throw std::invalid_argument("CFG 参数超出范围");
    std::unordered_set<unsigned> used;
    auto unique = [&](unsigned bit = 0, unsigned opposite = 0) {
        for (;;) {
            auto id = 1u + static_cast<unsigned>(edits.random() % 0xffffffu);
            if (bit && (id & bit) == (opposite & bit)) continue;
            if (used.insert(id).second) return id;
        }
    };
    cases_.reserve(actions);
    // For if/else the two destinations (action zero and exit) must differ
    // in bit 0 so each outcome selects a different route even at depth 1.
    actions_.push_back(unique(depth ? 1u : 0u));
    while (actions_.size() < actions) actions_.push_back(unique());
    if (!depth) return;

    offset_ = edits.name();
    ticket_ = edits.name();
    for (unsigned i = 0; i < depth; ++i) {
        const auto bit = 1u << i;
        const auto left = unique();
        layers_.push_back({bit, left, unique(bit, left)});
    }
    permute(edits_, layers_);
}

std::string Dispatcher::destination(std::size_t action) const {
    return number(actions_[action] + root());
}

std::string Dispatcher::finish() const {
    return number(root());
}

std::string Dispatcher::selector() const {
    return layers_.empty() ? state_ : state_ + " - " + offset_;
}

std::string Dispatcher::route() {
    // Each layer consumes a distinct ticket bit. Two tickets first differing
    // at this layer have the same incoming offset and take opposite edges.
    // The two outgoing ports are the next layer's two input labels.
    const auto previous = edits_.name();
    std::string code = "unsigned long " + offset_ + " = " + number(root()) + "; ";
    for (std::size_t i = 0; i < layers_.size(); ++i) {
        const auto& layer = layers_[i];
        const auto& next = layers_[(i + 1) % layers_.size()];
        const auto bit = number(layer.bit);
        const bool flip = (edits_.random() & 1u) != 0;
        auto arm = [&](unsigned from, unsigned to) {
            return "case " + number(from) + ": { " + offset_ + " = " + number(to) + "; break; } ";
        };
        auto a = arm(layer.left, flip ? next.right : next.left);
        auto b = arm(layer.right, flip ? next.left : next.right);
        if (edits_.random() & 1u) std::swap(a, b);
        // Maintain state == destination + offset at each join. All operands
        // are unsigned, so backward as well as forward deltas are well-defined.
        code += "{ const auto " + previous + " = " + offset_ + "; switch (((" + ticket_ +
                " & " + bit + ") == (" + offset_ + " & " + bit + ")) ? " + number(layer.left) +
                " : " + number(layer.right) + ") { " + a + b + "} " + state_ + " += " +
                offset_ + " - " + previous + "; } ";
    }
    return code;
}

void Dispatcher::edge(std::size_t from, const std::string& action, const std::string& next,
                      bool run_body) {
    cases_.push_back("case " + number(actions_[from]) + ": { " + action + " " + state_ +
                     " = " + next + "; " + (run_body ? "break;" : "continue;") + " } ");
}

std::string Dispatcher::emit(std::size_t entry, const std::string& body) {
    auto init = state_ + " = " + destination(entry);
    std::string walk;
    if (!layers_.empty()) {
        // An odd stride cycles through all low-bit patterns after 2^depth
        // visits. The counter is local to this evaluation, including recursion.
        const auto stride = number(static_cast<unsigned>(edits_.random() & 0xffffu) | 1u);
        init += ", " + ticket_ + " = " + number(static_cast<unsigned>(edits_.random() & 0xffffffu));
        walk = route() + ticket_ + " += " + stride + "; ";
    }
    permute(edits_, cases_);
    auto code = std::string("for (") + (layers_.empty() ? "unsigned " : "unsigned long ") +
                init + "; " + state_ + " != " + finish() + ";) { " + walk +
                "switch (" + selector() + ") { ";
    for (const auto& block : cases_) code += block;
    return code + "} " + body + " }";
}

std::string Dispatcher::branch(Rewrite& edits, unsigned depth, const std::string& condition,
                               const std::string& yes, const std::string& no, bool has_break) {
    const auto select = [&](const std::string& when_true, const std::string& when_false) {
        return "(" + condition + ") ? " + when_true + " : " + when_false;
    };
    const auto arms = [&](const std::string& value, const std::string& match) {
        // A switch around a user's break would change its target. The routing
        // switches have all ended before we enter this final selection.
        if (has_break) {
            return "if ((" + value + ") == " + match + ") { " + yes + " } else { " + no + " }";
        }
        return "switch (" + value + ") { case " + match + ": { " + yes +
               " } break; default: { " + no + " } break; }";
    };
    if (!depth) {
        const auto match = number(1u + static_cast<unsigned>(edits.random() % 0xffffffu));
        return arms(select(match, "0u"), match);
    }
    Dispatcher graph(edits, 1, depth);
    // Evaluate the original condition once. No new loop surrounds either arm,
    // so 'continue' keeps its original target.
    return "{ unsigned long " + graph.state_ + " = " +
           select(graph.destination(0), graph.finish()) + "; const auto " +
           graph.ticket_ + " = " + graph.state_ + "; " + graph.route() +
           arms(graph.selector(), number(graph.actions_[0])) + " }";
}

}  // namespace cp::detail
