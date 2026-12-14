#include "control.hpp"

#include <bitset>
#include <memory>

namespace cp::detail {
namespace {

// Build backwards from the continuation of each statement. Blocks have no
// implicit fallthrough, so changing their physical order cannot change a
// condition's evaluation count or the destination of a loop jump.
class Regions : private Control {
    using Index = std::size_t;
    static constexpr Index limit = 64;
    static constexpr Index done = limit;
    static constexpr Index unsupported = limit + 1;
    enum class Kind { action, condition, terminal };
    struct Step {
        Kind kind;
        std::string text;
        Index target;
        Index alternate;
        unsigned return_end = 0;
        std::unique_ptr<Regions> scoped{};
    };
    struct Loop {
        Index leave = unsupported;
        Index repeat = unsupported;
    };

    std::vector<Step> steps_;
    std::string setup_;
    Span range_;
    Index entry_ = done;
    Index remaining_ = limit;

    Index add(Kind kind, std::string text, Index target = done, Index alternate = done) {
        if (!remaining_ || target == unsupported || alternate == unsupported) {
            return unsupported;
        }
        --remaining_;
        steps_.push_back({kind, std::move(text), target, alternate});
        return steps_.size() - 1;
    }

    Index compound(CXCursor c, Index after, Loop enclosing) {
        const auto items = children(c);
        auto last = std::find_if(items.begin(), items.end(), [](CXCursor item) {
            return item.kind == CXCursor_DeclStmt;
        });
        if (last != items.end()) {
            // A declaration and the rest of its lifetime must live together.
            // The suffix can end with a transfer. Keep return / throw in
            // that scope, but send a loop jump to its owning loop's edge.
            const auto final_kind = items.back().kind;
            const bool terminal = final_kind == CXCursor_ReturnStmt ||
                                  final_kind == CXCursor_CXXThrowExpr;
            const bool jump = final_kind == CXCursor_BreakStmt || final_kind == CXCursor_ContinueStmt;
            const auto stop = items.end() - (terminal || jump ? 1 : 0);
            for (auto it = last; it != stop; ++it) {
                if (it->kind != CXCursor_DeclStmt &&
                    (!clang_isExpression(it->kind) || it->kind == CXCursor_CXXThrowExpr)) {
                    return unsupported;
                }
            }
            const auto first = statement(*last);
            const auto tail = statement(jump ? *(stop - 1) : items.back());
            if (!first || !tail || first.begin >= tail.end) return unsupported;
            if (jump) after = final_kind == CXCursor_BreakStmt ? enclosing.leave : enclosing.repeat;
            after = add(terminal ? Kind::terminal : Kind::action,
                        edits_.render({first.begin, tail.end}), terminal ? done : after);
            if (after != unsupported && final_kind == CXCursor_ReturnStmt) {
                steps_[after].return_end = tail.end;
            }
        }
        while (last != items.begin() && after != unsupported) {
            after = lower(*--last, after, enclosing);
        }
        return after;
    }

    Index conditional(CXCursor c, Span span, Index after, Loop enclosing) {
        const auto parts = children(c);
        if ((parts.size() != 2 && parts.size() != 3) || !clang_isExpression(parts[0].kind)) {
            return unsupported;
        }
        const auto word = next(span.begin);
        if (word >= tokens_.size() || tokens_[word].text != "if") return unsupported;
        const auto open = next(tokens_[word].span.end);
        const auto head = header(open, span.end);
        if (!head || !head->separators.empty()) return unsupported;
        const auto yes = statement(parts[1]);
        if (!yes || yes.begin < tokens_[head->close].span.end) return unsupported;
        const auto on_true = lower(parts[1], after, enclosing);
        if (on_true == unsupported) return unsupported;
        const auto on_false = parts.size() == 3 ? lower(parts[2], after, enclosing) : after;
        const Span test{tokens_[open].span.end, tokens_[head->close].span.begin};
        if (!test) return unsupported;
        return add(Kind::condition, edits_.render(test), on_true, on_false);
    }

    Index loop(CXCursor c, Span span, Index after, bool outermost) {
        const bool is_for = c.kind == CXCursor_ForStmt;
        const bool is_do = c.kind == CXCursor_DoStmt;
        const auto parts = children(c);
        if (parts.size() < 2 || (!is_for && parts.size() != 2)) return unsupported;
        for (const auto part : parts) {
            if (part.kind == CXCursor_VarDecl) return unsupported;
        }
        const auto body = is_do ? parts.front() : parts.back();
        const auto extent = statement(body);
        if (!extent) return unsupported;
        const auto word = next(is_do ? extent.end : span.begin);
        if (word >= tokens_.size() || tokens_[word].text != (is_for ? "for" : "while")) {
            return unsupported;
        }
        const auto open = next(tokens_[word].span.end);
        const auto head = header(open, is_do ? span.end : extent.begin);
        if (!head || head->separators.size() != (is_for ? 2u : 0u)) return unsupported;
        Span test{tokens_[open].span.end, tokens_[head->close].span.begin};
        std::string init, advance;
        bool declaration = false;
        if (is_for) {
            const auto a = tokens_[head->separators[0]].span;
            const auto b = tokens_[head->separators[1]].span;
            if (next(a.end) >= head->separators[1]) return unsupported;
            if (next(test.begin) < head->separators[0]) {
                declaration = parts.front().kind == CXCursor_DeclStmt;
                if (declaration && !outermost) {
                    // A nested for-init must be re-created on every entry
                    // and destroyed before control returns to the parent.
                    // Plan its graph now, but defer emission until commit.
                    const auto index = add(Kind::action, {}, after);
                    if (index == unsupported) return unsupported;
                    auto inner = std::make_unique<Regions>(edits_, depth_);
                    inner->remaining_ = remaining_;
                    inner->range_ = span;
                    inner->entry_ = inner->loop(c, span, done, true);
                    remaining_ = inner->remaining_;
                    if (inner->entry_ == unsupported) return unsupported;
                    auto& step = steps_[index];
                    for (const auto& part : inner->steps_) {
                        if (part.return_end && (!step.return_end || part.return_end < step.return_end)) {
                            step.return_end = part.return_end;
                        }
                    }
                    step.scoped = std::move(inner);
                    return index;
                }
                init = edits_.render({test.begin, a.end});
            }
            if (next(b.end) < head->close) {
                advance = "(" + edits_.render({b.end, test.end}) + ");";
            }
            test = {a.end, b.begin};
        }
        if (!test) return unsupported;
        const auto check = add(Kind::condition, edits_.render(test), done, after);
        if (check == unsupported) return unsupported;
        const auto repeat = advance.empty() ? check : add(Kind::action, std::move(advance), check);
        if (repeat == unsupported) return unsupported;
        const auto first = lower(body, repeat, {after, repeat});
        if (first == unsupported) return unsupported;
        steps_[check].target = first;
        if (declaration) setup_ = std::move(init);
        else if (!init.empty()) return add(Kind::action, std::move(init), check);
        return is_do ? first : check;
    }

    Index lower(CXCursor c, Index after, Loop enclosing, bool outermost = false) {
        const auto span = statement(c);
        if (!span) return unsupported;
        switch (c.kind) {
        case CXCursor_NullStmt:
            return after;
        case CXCursor_BreakStmt:
            return enclosing.leave;
        case CXCursor_ContinueStmt:
            return enclosing.repeat;
        case CXCursor_CompoundStmt:
            return compound(c, after, enclosing);
        case CXCursor_IfStmt:
            return conditional(c, span, after, enclosing);
        case CXCursor_ForStmt:
        case CXCursor_WhileStmt:
        case CXCursor_DoStmt:
            return loop(c, span, after, outermost);
        case CXCursor_ReturnStmt: {
            const auto result = add(Kind::terminal, edits_.render(span));
            if (result != unsupported) steps_[result].return_end = span.end;
            return result;
        }
        case CXCursor_CXXThrowExpr:
            return add(Kind::terminal, edits_.render(span));
        default:
            if (clang_isExpression(c.kind)) return add(Kind::action, edits_.render(span), after);
            return unsupported;
        }
    }

    bool reaches_end(Index index, std::bitset<limit>& seen) const {
        if (index == done) return true;
        if (seen.test(index)) return false;
        seen.set(index);
        const auto& step = steps_[index];
        if (step.kind == Kind::terminal) return false;
        return reaches_end(step.target, seen) ||
            (step.kind == Kind::condition && reaches_end(step.alternate, seen));
    }

    struct Counts {
        unsigned regions = 0;
        unsigned blocks = 0;
    };

    std::optional<std::string> render(Counts& counts) const {
        if (entry_ >= steps_.size()) return {};
        const std::string_view source(syntax_.source.data() + range_.begin, range_.end - range_.begin);
        const auto lines = [](std::string_view s) {
            return static_cast<std::size_t>(std::count(s.begin(), s.end(), '\n'));
        };
        const auto total = lines(source);
        auto retained = lines(setup_);
        // Dead source after two returning arms must not introduce a
        // fallthrough path in a non-void function.
        std::bitset<limit> seen;
        const bool closed = !reaches_end(entry_, seen);
        std::optional<Index> first_return;
        Dispatcher graph(edits_, steps_.size(), depth_);
        const auto target = [&](Index index) {
            return index == done ? graph.finish() : graph.destination(index);
        };
        for (Index i = 0; i < steps_.size(); ++i) {
            const auto& step = steps_[i];
            if (step.return_end && step.return_end < range_.end &&
                (!first_return || step.return_end < steps_[*first_return].return_end)) {
                first_return = i;
            }
            if (step.scoped) {
                const auto nested = step.scoped->render(counts);
                if (!nested) return {};
                retained += lines(*nested);
                graph.edge(i, *nested, target(step.target));
                continue;
            }
            retained += lines(step.text);
            if (step.kind == Kind::terminal) {
                graph.terminal(i, step.text);
            } else if (step.kind == Kind::condition) {
                const auto yes = target(step.target);
                const auto no = target(step.alternate);
                graph.edge(i, "", "(" + step.text + ") ? " + yes + " : " + no);
            } else {
                graph.edge(i, step.text, target(step.target));
            }
        }
        if (retained > total) return {};
        const Dispatcher::Layout layout{closed, total - retained, source.find("\r\n") != source.npos,
                                        first_return};
        auto text = graph.emit(entry_, "", &layout);
        if (!setup_.empty()) text = "{ " + setup_ + " " + text + " }";
        ++counts.regions;
        counts.blocks += static_cast<unsigned>(steps_.size());
        return text;
    }

    void publish() {
        Counts counts;
        auto text = render(counts);
        if (!text || !commit(range_, std::move(*text))) return;
        for (auto i = syntax_.lower_bound(range_.begin);
             i < tokens_.size() && tokens_[i].span.begin < range_.end; ++i) {
            edits_.syntax.tokens[i].grouped = true;
        }
        edits_.result.regions += counts.regions - 1; // commit counted the outer group
        edits_.result.flattened += counts.regions;
        edits_.result.blocks += counts.blocks;
    }

    void flush(bool short_function = false) {
        if (steps_.size() >= 2 || (short_function && depth_ && !steps_.empty())) publish();
        steps_.clear();
        setup_.clear();
        remaining_ = limit;
        entry_ = done;
        range_ = {};
    }

public:
    using Control::Control;

    void block(FlowSite site) {
        if (site.cursor.kind != CXCursor_CompoundStmt ||
            grouped(syntax_.extent(site.cursor).begin)) return;
        const auto items = children(site.cursor);
        const bool single = site.allow_single &&
            std::count_if(items.begin(), items.end(), [](CXCursor c) {
                return c.kind != CXCursor_DeclStmt;
            }) == 1;
        for (auto it = items.rbegin(); it != items.rend(); ++it) {
            const auto c = *it;
            const auto span = statement(c);
            if (!span || grouped(span.begin) || !safe(span) || c.kind == CXCursor_DeclStmt) {
                flush();
                continue;
            }
            // A for-init declaration owns exactly the lifetime of this loop.
            // Never merge unrelated neighbours into that scope.
            bool isolated = false;
            if (c.kind == CXCursor_ForStmt) {
                const auto parts = children(c);
                isolated = !parts.empty() && parts.front().kind == CXCursor_DeclStmt;
            }
            if (range_ && (isolated || c.kind == CXCursor_ReturnStmt || c.kind == CXCursor_CXXThrowExpr ||
                           span.end > range_.begin || next(span.end) != syntax_.lower_bound(range_.begin) ||
                           (span.end < range_.begin && !safe({span.end, range_.begin})))) flush();
            const auto saved = steps_.size();
            auto first = lower(c, entry_, {}, true);
            if (first == unsupported) {
                // Speculation never modifies a previously built step.
                const bool full = !remaining_ && saved != 0;
                steps_.resize(saved);
                flush();
                if (!full) continue;
                first = lower(c, done, {}, true);
                if (first == unsupported) {
                    steps_.clear();
                    setup_.clear();
                    remaining_ = limit;
                    continue;
                }
            }
            entry_ = first;
            range_ = {span.begin, range_ ? range_.end : span.end};
            if (isolated || !remaining_ || single) flush(single);
        }
        flush();
    }
};
}  // namespace

void flatten_regions(Rewrite& edits, unsigned depth) {
    Regions pass(edits, depth);
    for (const auto site : edits.syntax.statements) pass.block(site);
}

}  // namespace cp::detail
