#pragma once

#include "dispatch.hpp"

#include <algorithm>
#include <optional>
#include <utility>

namespace cp::detail {

// The structural and local passes must agree about complete statement
// boundaries, preprocessor barriers and source positions.
class Control {
public:
    Control(Rewrite& edits, unsigned depth)
        : edits_(edits), depth_(depth), syntax_(edits.syntax), tokens_(syntax_.tokens) {}

protected:
    Rewrite& edits_;
    unsigned depth_;
    const Syntax& syntax_;
    const std::vector<Token>& tokens_;

    std::size_t next(unsigned offset) const {
        auto i = syntax_.lower_bound(offset);
        while (i < tokens_.size() && tokens_[i].kind == CXToken_Comment) ++i;
        return i;
    }

    bool grouped(unsigned offset) const {
        const auto i = syntax_.lower_bound(offset);
        return i < tokens_.size() && tokens_[i].grouped;
    }

    // A function-definition reorder may move a gap before a different
    // definition. Restrict that operation to physical whitespace so a
    // declaration, attribute, or other token cannot be moved past a use.
    bool whitespace(Span range) const {
        if (!range) return true;
        for (unsigned i = range.begin; i < range.end; ++i) {
            const auto c = syntax_.source[i];
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '\f' && c != '\v') {
                return false;
            }
        }
        return true;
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

    bool commit(Span span, std::string code, bool reordered = false) {
        // Do not shift later __LINE__ uses when discarding inter-token whitespace.
        const std::string_view original(syntax_.source.data() + span.begin, span.end - span.begin);
        const auto lines = std::count(original.begin(), original.end(), '\n');
        const auto retained = std::count(code.begin(), code.end(), '\n');
        if (retained > lines) return false;
        const auto newline = original.find("\r\n") == original.npos ? "\n" : "\r\n";
        for (auto i = retained; i < lines; ++i) code += newline;
        edits_.replace(span, std::move(code));
        ++edits_.result.regions;
        if (reordered) ++edits_.result.switches;
        return true;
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
};

}  // namespace cp::detail
