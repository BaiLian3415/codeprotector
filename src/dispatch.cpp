#include "dispatch.hpp"

#include <algorithm>
#include <numeric>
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

std::string Dispatcher::route(std::vector<std::size_t>* boundaries) {
    // Each layer consumes a distinct ticket bit. Two tickets first differing
    // at this layer have the same incoming offset and take opposite edges.
    // The two outgoing ports are the next layer's two input labels.
    const auto previous = edits_.name();
    std::string code = "unsigned long " + offset_ + " = " + number(root()) + "; ";
    for (std::size_t i = 0; i < layers_.size(); ++i) {
        if (boundaries) boundaries->push_back(code.size());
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

void Dispatcher::terminal(std::size_t from, const std::string& action) {
    cases_.push_back("case " + number(actions_[from]) + ": { " + action + " } ");
}

std::string Dispatcher::emit(std::size_t entry, const std::string& body, const Layout* layout) {
    auto init = state_ + " = " + destination(entry);
    std::string walk;
    std::vector<std::size_t> boundaries;
    if (!layers_.empty()) {
        // An odd stride cycles through all low-bit patterns after 2^depth
        // visits. The counter is local to this evaluation, including recursion.
        const auto stride = number(static_cast<unsigned>(edits_.random() & 0xffffu) | 1u);
        init += ", " + ticket_ + " = " + number(static_cast<unsigned>(edits_.random() & 0xffffffu));
        walk = route(layout ? &boundaries : nullptr) + ticket_ + " += " + stride + "; ";
    }
    std::vector<std::size_t> order(cases_.size());
    std::iota(order.begin(), order.end(), std::size_t{0});
    permute(edits_, order);
    if (layout && order.size() > 1 && order.front() == entry) {
        std::swap(order.front(), order.back());
    }
    if (layout && layout->first_return) {
        // A recursive call with a deduced result type must be lexically
        // preceded by the return that establishes the result type.
        const auto first = std::find(order.begin(), order.end(), *layout->first_return);
        std::iter_swap(order.begin(), first);
    }
    // With no ordinary exit, every terminating path contains a return or
    // throw. Keep that fact visible to the compiler's return analysis.
    const auto test = layout && layout->closed ? std::string{} : state_ + " != " + finish();
    auto code = std::string("for (") + (layers_.empty() ? "unsigned " : "unsigned long ") +
                init + "; " + test + ";) { ";
    for (auto& pos : boundaries) pos += code.size();
    code += walk + "switch (" + selector() + ") { ";
    for (const auto index : order) {
        if (layout) boundaries.push_back(code.size());
        code += cases_[index];
    }
    code += "} " + body + " }";
    if (!layout || !layout->newlines || boundaries.empty()) return code;
    // Redistribute discarded line breaks only at generated boundaries. Do
    // not split a token, a raw string, or a user expression.
    std::string result;
    std::size_t last = 0, used = 0;
    for (std::size_t i = 0; i < boundaries.size(); ++i) {
        result.append(code, last, boundaries[i] - last);
        last = boundaries[i];
        const auto target = (i + 1) * layout->newlines / boundaries.size();
        if (used < target && result.back() == ' ') result.pop_back();
        for (; used < target; ++used) result += layout->crlf ? "\r\n" : "\n";
    }
    result.append(code, last);
    return result;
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
