#include "dispatch.hpp"

#include <algorithm>
#include <optional>
#include <utility>

namespace cp::detail {
namespace {

class Flow {
public:
    Flow(Rewrite& edits, unsigned depth)
        : edits_(edits), depth_(depth), syntax_(edits.syntax), tokens_(syntax_.tokens) {}

    void process(FlowSite site) {
        const auto c = site.cursor;
        if (c.kind == CXCursor_CompoundStmt) {
            sequence(c, site.allow_single);
        } else if (c.kind == CXCursor_SwitchStmt) {
            switch_groups(c);
        } else if (c.kind == CXCursor_CXXForRangeStmt) {
            expression_body(c);
        } else if (c.kind == CXCursor_IfStmt) {
            branch(c);
        } else {
            loop(c);
        }
    }

private:
    Rewrite& edits_;
    unsigned depth_;
    const Syntax& syntax_;
    const std::vector<Token>& tokens_;

    std::size_t next(unsigned offset) const {
        auto i = syntax_.lower_bound(offset);
        while (i < tokens_.size() && tokens_[i].kind == CXToken_Comment) ++i;
        return i;
    }

    // Clang usually stops an expression at its last token, excluding the ';'.
    // Find the actual end, including for an unbraced nested statement.
    Span statement(CXCursor c) const {
        const auto span = syntax_.extent(c);
        if (!span) return {};
        switch (c.kind) {
        case CXCursor_CompoundStmt:
        case CXCursor_NullStmt:
        case CXCursor_DeclStmt:
            return span;
        case CXCursor_IfStmt:
        case CXCursor_SwitchStmt:
        case CXCursor_ForStmt:
        case CXCursor_WhileStmt:
        case CXCursor_CXXForRangeStmt: {
            const auto parts = children(c);
            if (parts.empty()) return {};
            const auto last = statement(parts.back());
            if (!last || last.end < span.end) return {};
            return {span.begin, last.end};
        }
        case CXCursor_DoStmt:
        case CXCursor_BreakStmt:
        case CXCursor_ContinueStmt:
        case CXCursor_ReturnStmt:
            break;
        default:
            if (!clang_isExpression(c.kind)) return {};
        }
        const auto semi = next(span.end);
        if (semi == tokens_.size() || tokens_[semi].text != ";") return {};
        return {span.begin, tokens_[semi].span.end};
    }

    bool safe(Span range, bool intercepts_break = false, bool* has_break = nullptr,
              bool allow_cases = false) const {
        if (!range) return false;
        unsigned switch_end = 0;
        for (auto i = syntax_.lower_bound(range.begin); i < tokens_.size(); ++i) {
            const auto& token = tokens_[i];
            if (token.span.begin >= range.end) break;
            const auto s = token.text;
            // A fully enclosed switch owns its labels. An externally owned
            // label could bypass the initializers of a newly inserted route.
            if (depth_ && s == "switch" && token.cursor.kind == CXCursor_SwitchStmt) {
                const auto inner = syntax_.extent(token.cursor);
                if (inner.begin == token.span.begin && inner.end <= range.end) {
                    switch_end = std::max(switch_end, inner.end);
                }
            }
            if (has_break && s == "break") *has_break = true;
            // A jump from outside the region must not cross a new initializer.
            if (token.frozen || token.cursor.kind == CXCursor_LabelStmt || s == "goto" ||
                (!allow_cases && token.span.begin >= switch_end && (s == "case" || s == "default")) ||
                s == "asm" || s == "__asm" || s == "__asm__" ||
                s == "co_await" || s == "co_yield" || s == "source_location" ||
                s == "__builtin_LINE" || s == "__builtin_COLUMN" || s == "__builtin_source_location" ||
                (intercepts_break && s == "break")) return false;
        }
        return true;
    }

    void commit(Span span, std::string code, bool reordered = false) {
        // Do not shift later __LINE__ uses when discarding inter-token whitespace.
        const std::string_view original(syntax_.source.data() + span.begin, span.end - span.begin);
        const auto lines = std::count(original.begin(), original.end(), '\n');
        const auto retained = std::count(code.begin(), code.end(), '\n');
        if (retained > lines) return;
        const auto newline = original.find("\r\n") == original.npos ? "\n" : "\r\n";
        for (auto i = retained; i < lines; ++i) code += newline;
        edits_.replace(span, std::move(code));
        ++edits_.result.regions;
        if (reordered) ++edits_.result.switches;
    }

    void expression_body(CXCursor loop) {
        if (!depth_) return;
        // Keep the compiler's loop header and object lifetime machinery.
        // Compound bodies have already been visited by sequence().
        const auto parts = children(loop);
        if (parts.empty() || !clang_isExpression(parts.back().kind) ||
            parts.back().kind == CXCursor_CXXThrowExpr) return;
        const auto span = statement(parts.back());
        if (!safe(span, true)) return;
        Dispatcher graph(edits_, 1, depth_);
        graph.edge(0, edits_.render(span), graph.finish());
        commit(span, graph.emit(0, ""));
    }

    void sequence(CXCursor block, bool allow_single) {
        const auto parts = children(block);
        // A short function or for body can have only one standalone
        // expression. Declarations and returns stay in their original scope.
        const bool single = depth_ && allow_single &&
            std::count_if(parts.begin(), parts.end(), [](CXCursor c) {
                return c.kind != CXCursor_DeclStmt && c.kind != CXCursor_ReturnStmt;
            }) == 1;
        // Only adjacent full expressions. A declaration, label, branch, macro,
        // or externally targeted jump ends the region.
        std::vector<Span> run;
        const auto flush = [&]() {
            if (run.size() >= 2 || (single && run.size() == 1)) {
                Dispatcher graph(edits_, run.size(), depth_);
                for (std::size_t i = 0; i < run.size(); ++i) {
                    const auto target = i + 1 == run.size() ? graph.finish() : graph.destination(i + 1);
                    graph.edge(i, edits_.render(run[i]), target);
                }
                commit({run.front().begin, run.back().end}, graph.emit(0, ""));
            }
            run.clear();
        };
        for (const auto c : parts) {
            const auto span = clang_isExpression(c.kind) && c.kind != CXCursor_CXXThrowExpr
                                ? statement(c) : Span{};
            if (!safe(span, true)) {
                flush();
                continue;
            }
            if (!run.empty()) {
                const auto i = next(run.back().end);
                if (i == tokens_.size() || tokens_[i].span.begin != span.begin ||
                    (run.back().end < span.begin && !safe({run.back().end, span.begin}))) flush();
            }
            run.push_back(span);
            if (run.size() == 32) flush();
        }
        flush();
    }

    struct Header {
        std::size_t close = 0;
        std::vector<std::size_t> separators;
    };

    std::optional<Header> header(std::size_t open, unsigned limit) const {
        if (open >= tokens_.size() || tokens_[open].text != "(") return {};
        Header result;
        unsigned nesting = 0;
        for (auto i = open + 1; i < tokens_.size() && tokens_[i].span.begin < limit; ++i) {
            const auto s = tokens_[i].text;
            if (s == "(" || s == "{" || s == "[" || s == "<%" || s == "<:") {
                ++nesting;
            } else if (s == ")" || s == "}" || s == "]" || s == "%>" || s == ":>") {
                if (!nesting) {
                    if (s != ")") return {};
                    result.close = i;
                    return result;
                }
                --nesting;
            } else if (s == ";" && !nesting) {
                result.separators.push_back(i);
            }
        }
        return {};
    }

    Span decision_name(CXCursor declaration, Span condition) const {
        const auto extent = syntax_.extent(declaration);
        if (!depth_ || !extent || extent.begin < condition.begin || extent.end > condition.end) return {};
        const auto pos = syntax_.location(declaration);
        const auto i = syntax_.lower_bound(pos);
        if (i == tokens_.size() || tokens_[i].span.begin != pos ||
            tokens_[i].kind != CXToken_Identifier || tokens_[i].text != spelling(declaration)) return {};
        return tokens_[i].span;
    }

    struct Predicate {
        std::string setup;
        std::string condition;
        std::size_t body;
    };

    // The order of the init-statement and the condition variable in libclang's
    // child list is not necessarily their spelling order. Split only at a
    // top-level semicolon and bind a declared condition by its source location.
    std::optional<Predicate> predicate(Span range, const std::vector<CXCursor>& parts) const {
        const auto first = next(range.begin);
        if (first == tokens_.size() || tokens_[first].text != "if") return {};
        const auto open = next(tokens_[first].span.end);
        const auto head = header(open, range.end); // excludes constexpr/consteval
        if (!head || head->separators.size() > (depth_ ? 1u : 0u)) return {};
        const auto begin = tokens_[open].span.end;
        const auto test = head->separators.empty() ? begin : tokens_[head->separators[0]].span.end;
        const auto close = head->close;
        const auto end = tokens_[close].span.begin;
        if (test >= end) return {};
        Span name;
        bool expression = false;
        std::size_t body = parts.size();
        for (std::size_t i = 0; i < parts.size(); ++i) {
            const auto extent = syntax_.extent(parts[i]);
            if (!extent) return {};
            if (extent.begin >= tokens_[close].span.end) {
                body = i;
                break;
            }
            if (extent.begin < test) continue;
            if (parts[i].kind == CXCursor_VarDecl) {
                if (name) return {};
                name = decision_name(parts[i], {test, end});
                if (!name) return {};
            } else if (clang_isExpression(parts[i].kind)) {
                expression = true;
            }
        }
        if (body == parts.size() || (!name && !expression)) return {};
        if (name) {
            return Predicate{edits_.render({begin, end}) + ";", edits_.render(name), body};
        }
        return Predicate{edits_.render({begin, test}), edits_.render({test, end}), body};
    }

    void branch(CXCursor c) {
        const auto range = statement(c);
        bool has_break = false;
        if (!safe(range, !depth_, &has_break)) return;
        const auto parts = children(c);
        const auto pred = predicate(range, parts);
        if (!pred || parts.size() - pred->body > 2) return;
        const auto then_part = statement(parts[pred->body]);
        if (!then_part) return;
        const bool has_else = parts.size() - pred->body == 2;
        const auto otherwise = has_else ? statement(parts.back()) : Span{};
        if (has_else && !otherwise) return;
        const auto yes = edits_.render(then_part);
        const auto no = otherwise ? edits_.render(otherwise) : std::string{};
        auto code = Dispatcher::branch(edits_, depth_, pred->condition, yes, no, has_break);
        if (!pred->setup.empty()) code = "{ " + pred->setup + " " + code + " }";
        commit(range, std::move(code));
    }

    static bool stops(CXCursor c) {
        // Only a definite transfer at the end of this arm permits a split.
        while (c.kind == CXCursor_CompoundStmt) {
            const auto block = children(c);
            if (block.empty()) return false;
            c = block.back();
        }
        return c.kind == CXCursor_BreakStmt || c.kind == CXCursor_ContinueStmt ||
               c.kind == CXCursor_ReturnStmt || c.kind == CXCursor_CXXThrowExpr;
    }

    void switch_groups(CXCursor c) {
        if (!depth_) return;
        const auto parts = children(c);
        if (parts.empty() || parts.back().kind != CXCursor_CompoundStmt) return;
        const auto block = parts.back();
        const auto span = syntax_.extent(block);
        if (!safe(span, false, nullptr, true)) return;
        const auto open = next(span.begin);
        const auto after = syntax_.lower_bound(span.end);
        if (open >= tokens_.size() || tokens_[open].text != "{" || after <= open + 1 ||
            tokens_[after - 1].text != "}") return;
        const auto close = after - 1;
        std::size_t count = 0;
        for (auto i = open + 1; i < close; ++i) {
            if (tokens_[i].text == "case" || tokens_[i].text == "default") ++count;
        }
        if (count < 2) return;

        // Keep stacked labels and every fallthrough chain together. If a
        // declaration shares the switch scope, moving it could change lookup.
        std::vector<Span> groups;
        unsigned start = 0;
        std::size_t seen = 0;
        bool terminated = false;
        for (auto item : children(block)) {
            const auto label = [](CXCursor node) {
                return node.kind == CXCursor_CaseStmt || node.kind == CXCursor_DefaultStmt;
            };
            if (label(item)) {
                const auto extent = syntax_.extent(item);
                if (!extent || extent.begin >= tokens_[close].span.begin) return;
                if (!start) {
                    const auto first = next(tokens_[open].span.end);
                    if (first >= close || tokens_[first].span.begin != extent.begin) return;
                    start = extent.begin;
                } else if (terminated) {
                    groups.push_back({start, extent.begin});
                    start = extent.begin;
                }
                while (label(item)) {
                    ++seen;
                    const auto arm = children(item);
                    if (arm.empty()) return;
                    item = arm.back();
                }
            }
            if (!start || item.kind == CXCursor_DeclStmt) return;
            terminated = stops(item);
        }
        if (!start || seen != count) return; // Nested or non-top-level label.
        // A final arm that falls off the closing brace must remain last.
        if (terminated) groups.push_back({start, tokens_[close].span.begin});
        if (groups.size() < 2) return;
        const Span range{groups.front().begin, groups.back().end};
        for (auto i = groups.size(); i > 1; --i) {
            std::swap(groups[i - 1], groups[edits_.random() % i]);
        }
        if (std::is_sorted(groups.begin(), groups.end(),
                           [](Span a, Span b) { return a.begin < b.begin; })) {
            std::swap(groups.front(), groups.back());
        }
        std::string code;
        for (const auto group : groups) code += edits_.render(group);
        commit(range, std::move(code), true);
    }

    void declared_loop(Span range, Span body, Span test, Span name,
                       const std::string& init, const std::string& advance) {
        auto action = edits_.render(body);
        if (!advance.empty()) {
            // The increment can use the decision variable. Keep it alive
            // through that expression, even on continue. A break skips it.
            const auto completed = edits_.name();
            action = "bool " + completed + " = false; for (; !" + completed + "; " +
                     completed + " = true) { " + action + " } if (!" + completed +
                     ") break; " + advance;
        }
        const auto select = Dispatcher::branch(edits_, depth_, edits_.render(name), action,
                                               "break;", true);
        commit(range, "{ " + init + " for (;;) { " + edits_.render(test) + "; " + select + " } }");
    }

    void loop(CXCursor c) {
        const auto span = statement(c);
        if (!safe(span)) return;
        const bool is_do = c.kind == CXCursor_DoStmt;
        const bool is_for = c.kind == CXCursor_ForStmt;
        const auto parts = children(c);
        if (parts.size() < 2) return;
        const auto declaration = std::find_if(parts.begin(), parts.end(), [](CXCursor child) {
            return child.kind == CXCursor_VarDecl;
        });
        if (!is_for && parts.size() != (declaration == parts.end() ? 2u : 3u)) return;
        const auto body = statement(is_do ? parts.front() : parts.back());
        if (!body) return;
        const auto keyword = next(is_do ? body.end : span.begin);
        if (keyword == tokens_.size() || tokens_[keyword].text != (is_for ? "for" : "while")) return;
        const auto open = next(tokens_[keyword].span.end);
        const auto head = header(open, is_do ? span.end : body.begin);
        if (!head || head->separators.size() != (is_for ? 2u : 0u)) return;
        const auto close = head->close;
        Span test{tokens_[open].span.end, tokens_[close].span.begin};
        std::string init, advance;
        if (is_for) {
            const auto& separators = head->separators;
            const auto a = tokens_[separators[0]].span;
            const auto b = tokens_[separators[1]].span;
            if (next(a.end) >= separators[1]) return; // Keep infinite loops intact.
            if (next(test.begin) < separators[0]) init = edits_.render({test.begin, a.end});
            if (next(b.end) < close) advance = "(" + edits_.render({b.end, test.end}) + ");";
            test = {a.end, b.begin};
        }
        if (!test) return;
        if (declaration != parts.end()) {
            const auto name = decision_name(*declaration, test);
            if (!name) return;
            const auto kind = clang_getCanonicalType(clang_getCursorType(*declaration)).kind;
            const bool scalar = (kind >= CXType_Bool && kind <= CXType_NullPtr) ||
                kind == CXType_Pointer || kind == CXType_Enum || kind == CXType_MemberPointer;
            // GCC 14 and Clang 19 place nontrivial destruction on different
            // sides of the increment. Preserve the original header in this
            // case, also for references and dependent types.
            if (!advance.empty() && !scalar) expression_body(c);
            else declared_loop(span, body, test, name, init, advance);
            return;
        }
        const auto condition = edits_.render(test);
        Dispatcher graph(edits_, advance.empty() ? 2 : 3, depth_);
        graph.edge(0, "", "(" + condition + ") ? " + graph.destination(1) + " : " + graph.finish());
        graph.edge(1, "", graph.destination(advance.empty() ? 0 : 2), true);
        if (!advance.empty()) graph.edge(2, advance, graph.destination(0));
        // The body lives OUTSIDE the switch: break exits the loop and continue
        // follows the preselected increment/test edge, just as in the original.
        auto machine = graph.emit(is_do ? 1 : 0, edits_.render(body));
        commit(span, "{ " + init + " " + machine + " }");
    }
};

}  // namespace

void transform_flow(Rewrite& edits, unsigned depth) {
    Flow pass(edits, depth);
    // Preorder traversal recorded parents before their children.
    const auto& nodes = edits.syntax.statements;
    for (auto it = nodes.rbegin(); it != nodes.rend(); ++it) pass.process(*it);
}

}  // namespace cp::detail
