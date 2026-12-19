#include "control.hpp"

#include <numeric>

namespace cp::detail {
namespace {

struct Function {
    std::string name;
    Span definition;
    Span signature;
};

// Reorder complete definitions only inside an uninterrupted run in one
// namespace. Keep every dependency visible at the point where it is used.
class Functions : private Control {
    using Names = std::unordered_set<std::string_view>;
    std::vector<Function> group_;
    Names seen_;

    std::optional<Function> read(CXCursor c) const {
        const auto span = syntax_.extent(c);
        if (!safe(span, false, nullptr, true)) return {};
        const auto name = spelling(c);
        // These names can be found implicitly by language constructs.
        if (name.empty() || name == "begin" || name == "end" || name == "get" ||
            name.substr(0, 8) == "operator") return {};
        const auto parts = children(c);
        if (parts.empty() || parts.back().kind != CXCursor_CompoundStmt) return {};
        const auto body = syntax_.extent(parts.back());
        if (!body || body.begin <= span.begin || body.end != span.end) return {};
        const auto first = syntax_.lower_bound(span.begin);
        const auto last = syntax_.lower_bound(body.begin);
        if (last <= first || last >= tokens_.size() || tokens_[first].span.begin != span.begin ||
            tokens_[last].text != "{") return {};
        // Attributes can start before a FunctionDecl's reported extent.
        auto previous = first;
        while (previous && tokens_[previous - 1].kind == CXToken_Comment) --previous;
        if (previous) {
            const auto& before = tokens_[previous - 1];
            if (before.text != "}" && before.text != "{" && before.text != ";" &&
                before.cursor.kind != CXCursor_InclusionDirective) return {};
        }
        // Only ordinary functions with simple explicit signatures. Deduced
        // returns, template specializations, defaults and attributes cannot
        // in general be safely repeated in a forward declaration.
        const auto location = syntax_.location(c);
        bool named = false;
        unsigned parens = 0;
        for (auto i = first; i < last; ++i) {
            const auto& token = tokens_[i];
            const auto s = token.text;
            if (token.kind == CXToken_Comment) continue;
            if (token.span.begin == location && token.kind == CXToken_Identifier && s == name) {
                if (i != first && tokens_[i - 1].text == "::") return {};
                named = true;
            } else if (token.kind == CXToken_Identifier) {
                // libclang sometimes gives a namespace-qualified typedef
                // the cursor of the surrounding function or parameter.
                const bool qualified = i != first && tokens_[i - 1].text == "::";
                if (!qualified && token.cursor.kind != CXCursor_TypeRef &&
                    token.cursor.kind != CXCursor_NamespaceRef &&
                    !(token.cursor.kind == CXCursor_ParmDecl &&
                      syntax_.location(token.cursor) == token.span.begin)) return {};
            } else if (s == "(") {
                if (!named || ++parens != 1) return {};
            } else if (s != ")" && s != "static" && s != "inline" && s != "noexcept" &&
                       s != "void" && s != "const" && s != "volatile" && s != "char" &&
                       s != "bool" && s != "int" && s != "short" && s != "long" &&
                       s != "float" && s != "double" && s != "signed" && s != "unsigned" &&
                       s != "wchar_t" && s != "char8_t" && s != "char16_t" && s != "char32_t" &&
                       s != "*" && s != "&" && s != "&&" && s != "," && s != "::") return {};
        }
        if (!named || parens != 1) return {};
        return Function{name, span, {span.begin, body.begin}};
    }

    void remember(Span span, Names& names) const {
        for (auto i = syntax_.lower_bound(span.begin);
             i < tokens_.size() && tokens_[i].span.begin < span.end; ++i) {
            if (tokens_[i].kind == CXToken_Identifier) names.insert(tokens_[i].text);
        }
    }

    std::string prototype(Span signature) const {
        auto result = edits_.render(signature);
        for (auto& c : result) {
            if (c == '\n' || c == '\r' || c == '\t') c = ' ';
        }
        while (!result.empty() && result.back() == ' ') result.pop_back();
        return result + "; ";
    }

    void shuffle() {
        std::vector<std::size_t> order(group_.size());
        std::iota(order.begin(), order.end(), std::size_t{0});
        // Sattolo's algorithm produces one cycle, with no fixed positions.
        for (auto i = order.size(); i > 1; --i) {
            std::swap(order[i - 1], order[edits_.random() % (i - 1)]);
        }
        Names used;
        std::string declarations, definitions;
        for (std::size_t i = 0; i < order.size(); ++i) {
            const auto& fn = group_[order[i]];
            if (used.count(fn.name)) declarations += prototype(fn.signature);
            remember(fn.definition, used);
            if (i) {
                const auto gap = edits_.render({group_[i - 1].definition.end, group_[i].definition.begin});
                definitions += gap.empty() ? " " : gap;
            }
            definitions += edits_.render(fn.definition);
        }
        const Span area{group_.front().definition.begin, group_.back().definition.end};
        edits_.replace(area, declarations + definitions);
        edits_.result.moved += static_cast<unsigned>(group_.size());
    }

    void flush() {
        if (group_.size() > 1) shuffle();
        group_.clear();
        seen_.clear();
    }

public:
    explicit Functions(Rewrite& edits) : Control(edits, 0) {}

    void run() {
        for (const auto cursor : syntax_.functions) {
            auto fn = read(cursor);
            if (!fn) {
                flush();
                continue;
            }
            if (!group_.empty()) {
                const auto start = group_.back().definition.end;
                const auto end = fn->definition.begin;
                // A later declaration must not shadow an existing reference
                // or add a candidate to an earlier overload set.
                if (start > end || !whitespace({start, end}) ||
                    next(start) != syntax_.lower_bound(end) ||
                    (start < end && !safe({start, end})) || seen_.count(fn->name) ||
                    group_.size() == 32) flush();
            }
            remember(fn->definition, seen_);
            group_.push_back(std::move(*fn));
        }
        flush();
    }
};

}  // namespace

void reorder_functions(Rewrite& edits) {
    Functions(edits).run();
}

}  // namespace cp::detail
