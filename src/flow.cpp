#include "rewrite.hpp"

#include <algorithm>
#include <utility>

namespace cp::detail {
namespace {

// The dispatcher only transfers control. Original variables and objects keep
// their lexical scopes. No declaration is hoisted across a lifetime boundary.
class Dispatcher {
public:
    Dispatcher(Rewrite& edits, std::size_t count) : state_(edits.name()) {
        while (labels_.size() < count) {
            auto label = "0x" + hex(1 + edits.random() % 0xffffffu) + "u";
            if (std::find(labels_.begin(), labels_.end(), label) == labels_.end()) {
                labels_.push_back(std::move(label));
            }
        }
    }

    const std::string& label(std::size_t i) const { return labels_[i]; }

    void edge(std::size_t from, const std::string& action, const std::string& next,
              bool run_body = false) {
        cases_.push_back("case " + label(from) + ": { " + action + " " + state_ +
                         " = " + next + "; " + (run_body ? "break;" : "continue;") + " } ");
    }

    std::string emit(Rewrite& edits, std::size_t entry, const std::string& body) {
        // Permute the physical cases without changing any outgoing edge.
        for (std::size_t i = cases_.size(); i > 1; --i) {
            std::swap(cases_[i - 1], cases_[edits.random() % i]);
        }
        std::string result = "for (unsigned " + state_ + " = " + label(entry) + "; " +
                             state_ + " != 0u;) { switch (" + state_ + ") { ";
        for (const auto& block : cases_) result += block;
        return result + "} " + body + " }";
    }

private:
    std::string state_;
    std::vector<std::string> labels_;
    std::vector<std::string> cases_;
};

class Flow {
public:
    explicit Flow(Rewrite& edits) : edits_(edits), syntax_(edits.syntax), tokens_(syntax_.tokens) {}

    void process(CXCursor c) {
        if (c.kind == CXCursor_CompoundStmt) {
            sequence(c);
        } else if (c.kind == CXCursor_IfStmt) {
            branch(c);
        } else {
            loop(c);
        }
    }

private:
    Rewrite& edits_;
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

    bool safe(Span range, bool intercepts_break = false) const {
        if (!range) return false;
        for (auto i = syntax_.lower_bound(range.begin); i < tokens_.size(); ++i) {
            const auto& token = tokens_[i];
            if (token.span.begin >= range.end) break;
            const auto s = token.text;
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

    void sequence(CXCursor block) {
        // Only adjacent full expressions. A declaration, label, branch, macro,
        // or externally targeted jump ends the region.
        std::vector<Span> run;
        const auto flush = [&]() {
            if (run.size() >= 2) {
                Dispatcher graph(edits_, run.size());
                for (std::size_t i = 0; i < run.size(); ++i) {
                    graph.edge(i, edits_.render(run[i]), i + 1 == run.size() ? "0u" : graph.label(i + 1));
                }
                commit({run.front().begin, run.back().end}, graph.emit(edits_, 0, ""));
            }
            run.clear();
        };
        for (const auto c : children(block)) {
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
        if (!safe(range, true)) return;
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
        const auto label = "0x" + hex(1 + edits_.random() % 0xffffffu) + "u";
        auto code = "switch ((" + condition + ") ? " + label + " : 0u) { case " + label +
                    ": { " + edits_.render(then_part) + " } break; default: { ";
        if (otherwise) code += edits_.render(otherwise);
        commit(range, code + " } break; }");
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
        Dispatcher graph(edits_, advance.empty() ? 2 : 3);
        graph.edge(0, "", "(" + condition + ") ? " + graph.label(1) + " : 0u");
        graph.edge(1, "", graph.label(advance.empty() ? 0 : 2), true);
        if (!advance.empty()) graph.edge(2, advance, graph.label(0));
        // The body lives OUTSIDE the switch: break exits the loop and continue
        // follows the preselected increment/test edge, just as in the original.
        auto machine = graph.emit(edits_, is_do ? 1 : 0, edits_.render(body));
        commit(span, "{ " + init + " " + machine + " }");
    }
};

}  // namespace

void transform_flow(Rewrite& edits) {
    Flow pass(edits);
    // Preorder traversal recorded parents before their children.
    const auto& nodes = edits.syntax.statements;
    for (auto it = nodes.rbegin(); it != nodes.rend(); ++it) pass.process(*it);
}

}  // namespace cp::detail
