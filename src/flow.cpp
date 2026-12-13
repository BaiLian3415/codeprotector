#include "dispatch.hpp"

#include <algorithm>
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
            sequence(c, site.function_body);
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

    bool safe(Span range, bool intercepts_break = false, bool* has_break = nullptr) const {
        if (!range) return false;
        for (auto i = syntax_.lower_bound(range.begin); i < tokens_.size(); ++i) {
            const auto& token = tokens_[i];
            if (token.span.begin >= range.end) break;
            const auto s = token.text;
            if (has_break && s == "break") *has_break = true;
            // A jump from outside the region must not cross a new initializer.
            if (token.frozen || token.cursor.kind == CXCursor_LabelStmt || s == "goto" ||
                s == "case" || s == "default" || s == "asm" || s == "__asm" || s == "__asm__" ||
                s == "co_await" || s == "co_yield" || s == "source_location" ||
                s == "__builtin_LINE" || s == "__builtin_COLUMN" || s == "__builtin_source_location" ||
                (intercepts_break && s == "break")) return false;
        }
        return true;
    }

    void commit(Span span, std::string code) {
        // Do not shift later __LINE__ uses when discarding inter-token whitespace.
        const std::string_view original(syntax_.source.data() + span.begin, span.end - span.begin);
        const auto lines = std::count(original.begin(), original.end(), '\n');
        const auto retained = std::count(code.begin(), code.end(), '\n');
        if (retained > lines) return;
        const auto newline = original.find("\r\n") == original.npos ? "\n" : "\r\n";
        for (auto i = retained; i < lines; ++i) code += newline;
        edits_.replace(span, std::move(code));
        ++edits_.result.regions;
    }

    void sequence(CXCursor block, bool function_body) {
        const auto parts = children(block);
        // Give a small straight-line function (e.g. one output call and a
        // return) a route, without wrapping every single nested loop body.
        const bool single = depth_ && function_body &&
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

    // The entire expression between parentheses is evaluated exactly once as
    // a contextual bool. Never use operator! or invert a comparison.
    void branch(CXCursor c) {
        const auto range = statement(c);
        bool has_break = false;
        if (!safe(range, !depth_, &has_break)) return;
        const auto parts = children(c);
        if ((parts.size() != 2 && parts.size() != 3) || !clang_isExpression(parts.front().kind)) return;
        const auto first = next(range.begin);
        if (first == tokens_.size() || tokens_[first].text != "if") return;
        const auto open = next(tokens_[first].span.end);
        if (open == tokens_.size() || tokens_[open].text != "(") return;
        const auto then_part = statement(parts[1]);
        if (!then_part) return;
        const auto close = next(syntax_.extent(parts[0]).end);
        if (close >= tokens_.size() || tokens_[close].text != ")" ||
            tokens_[close].span.end > then_part.begin) return;
        const auto otherwise = parts.size() == 3 ? statement(parts[2]) : Span{};
        if (parts.size() == 3 && !otherwise) return;
        const auto condition = edits_.render({tokens_[open].span.end, tokens_[close].span.begin});
        const auto yes = edits_.render(then_part);
        const auto no = otherwise ? edits_.render(otherwise) : std::string{};
        commit(range, Dispatcher::branch(edits_, depth_, condition, yes, no, has_break));
    }

    void loop(CXCursor c) {
        const auto span = statement(c);
        if (!safe(span)) return;
        const bool is_do = c.kind == CXCursor_DoStmt;
        const bool is_for = c.kind == CXCursor_ForStmt;
        const auto parts = children(c);
        if (parts.size() < 2 || (!is_for && parts.size() != 2)) return;
        for (const auto child : parts) {
            if (child.kind == CXCursor_VarDecl) return; // e.g. while (int n = read())
        }
        const auto body = statement(is_do ? parts.front() : parts.back());
        if (!body) return;
        const auto keyword = next(is_do ? body.end : span.begin);
        if (keyword == tokens_.size() || tokens_[keyword].text != (is_for ? "for" : "while")) return;
        const auto open = next(tokens_[keyword].span.end);
        if (open == tokens_.size() || tokens_[open].text != "(") return;
        const auto after = syntax_.lower_bound(is_do ? span.end : body.begin);
        auto close = after;
        while (close > open && (tokens_[close - 1].kind == CXToken_Comment ||
                                (is_do && tokens_[close - 1].text == ";"))) --close;
        if (close <= open + 1 || tokens_[close - 1].text != ")") return;
        --close;
        Span test{tokens_[open].span.end, tokens_[close].span.begin};
        std::string init, advance;
        if (is_for) {
            std::vector<std::size_t> separators;
            for (auto i = open + 1; i < close; ++i) {
                if (tokens_[i].text == ";") separators.push_back(i);
            }
            if (separators.size() != 2) return;
            const auto a = tokens_[separators[0]].span;
            const auto b = tokens_[separators[1]].span;
            if (next(a.end) >= separators[1]) return; // Keep infinite loops intact.
            if (next(test.begin) < separators[0]) init = edits_.render({test.begin, a.end});
            if (next(b.end) < close) advance = edits_.render({b.end, test.end}) + ";";
            test = {a.end, b.begin};
        }
        if (!test) return;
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
