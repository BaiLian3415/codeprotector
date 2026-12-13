#include "rewrite.hpp"

#include <charconv>
#include <iterator>
#include <stdexcept>
#include <utility>

namespace cp::detail {
namespace {

constexpr auto overlap = "源码改写区间重叠，已停止写出";
constexpr std::size_t output_limit = 64u * 1024 * 1024;

bool local(CXCursor cursor) {
    if (cursor.kind != CXCursor_ParmDecl && cursor.kind != CXCursor_VarDecl) return false;
    const auto storage = clang_Cursor_getStorageClass(cursor);
    if (storage == CX_SC_Extern || storage == CX_SC_PrivateExtern) return false;
    switch (clang_getCursorSemanticParent(cursor).kind) {
    case CXCursor_FunctionDecl:
    case CXCursor_CXXMethod:
    case CXCursor_Constructor:
    case CXCursor_Destructor:
    case CXCursor_ConversionFunction:
    case CXCursor_FunctionTemplate:
        return true;
    default:
        return false;
    }
}

void rename_variables(Rewrite& edits) {
    const auto& tree = edits.syntax;
    // Declaration locations distinguish same-spelled locals in nested scopes.
    // Preserve a symbol if any use is outside the editable main file.
    struct Symbol {
        std::string name;
        std::vector<Span> occurrences;
    };
    std::map<unsigned, Symbol> symbols;
    std::unordered_set<std::string> keep;
    std::unordered_set<std::string> candidates;
    for (const auto& token : tree.tokens) {
        if (token.kind != CXToken_Identifier) continue;
        const auto c = token.cursor;
        if (token.frozen || clang_isInvalid(c.kind)) {
            keep.emplace(token.text);
        } else if (local(c) && tree.location(c) == token.span.begin &&
                   spelling(c) == token.text && !tree.external_references.count(token.span.begin) &&
                   tree.extent(clang_getCursorSemanticParent(c))) {
            symbols.emplace(token.span.begin, Symbol{std::string(token.text), {token.span}});
            candidates.emplace(token.text);
        }
    }
    for (const auto& token : tree.tokens) {
        if (token.kind != CXToken_Identifier || token.frozen) continue;
        const auto c = token.cursor;
        const auto ref = clang_getCursorReferenced(c);
        if ((c.kind == CXCursor_DeclRefExpr || c.kind == CXCursor_VariableRef ||
             c.kind == CXCursor_UnexposedExpr) &&
            (ref.kind == CXCursor_ParmDecl || ref.kind == CXCursor_VarDecl)) {
            auto found = symbols.find(tree.location(ref));
            if (found != symbols.end()) {
                if (token.text != found->second.name) keep.insert(found->second.name);
                else found->second.occurrences.push_back(token.span);
            }
            continue;
        }
        // Some names (notably the RHS of a reference init-capture) get only a
        // surrounding LambdaExpr cursor. A missed use can legally rebind to a
        // global after renaming, so even a successful reparse is not enough.
        const std::string name(token.text);
        if (candidates.count(name) &&
            (tree.location(c) != token.span.begin ||
             (!clang_isDeclaration(c.kind) && !clang_isDeclaration(ref.kind)))) {
            keep.insert(name);
        }
    }
    for (const auto& [offset, symbol] : symbols) {
        if (keep.count(symbol.name)) continue;
        const auto replacement = edits.name();
        for (const auto span : symbol.occurrences) edits.replace(span, replacement);
        ++edits.result.symbols;
    }
}

std::string integer(Rewrite& edits, const Token& token) {
    const auto text = token.text;
    if (clang_getCursorType(token.cursor).kind != CXType_Int || text.empty()) return {};
    // In C++ a null pointer constant must remain a literal zero.
    if (text == "0") return "0x0";
    if (text.front() == '0') return {};
    int value = 0;
    const auto* end = text.data() + text.size();
    const auto parsed = std::from_chars(text.data(), end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end || value <= 0) return {};
    // Both operands and the result have type int, including in constant expressions.
    const auto mask = 1 + edits.random() % 0x7fffu;
    return "(0x" + hex(mask) + " ^ 0x" + hex(mask ^ static_cast<unsigned>(value)) + ")";
}

std::string string_literal(std::string_view text) {
    // Only ordinary ASCII string tokens. Preserve escape sequences and skip
    // raw, prefixed, user-defined and character-set-sensitive literals.
    if (text.size() <= 2 || text.front() != '"' || text.back() != '"') return {};
    std::string result = "\"";
    for (std::size_t i = 1; i + 1 < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c == '\\') {
            if (std::string_view("'\"?\\abfnrtv").find(text[i + 1]) == std::string_view::npos) return {};
            result.append(text.substr(i, 2));
            ++i;
        } else if (c >= 32 && c < 127 && c != '"') {
            // Three octal digits cannot consume a following digit.
            result += '\\';
            result += static_cast<char>('0' + (c >> 6));
            result += static_cast<char>('0' + ((c >> 3) & 7));
            result += static_cast<char>('0' + (c & 7));
        } else {
            return {};
        }
    }
    result += '"';
    return result;
}

bool removable(std::string_view text) {
    return text.find("SPDX-") == text.npos && text.find("Copyright") == text.npos &&
           text.find("copyright") == text.npos && text.find("@license") == text.npos &&
           text.substr(0, 3) != "/*!" && text.substr(0, 3) != "//!";
}

void rewrite_tokens(Rewrite& edits, const Options& options) {
    for (auto& token : edits.syntax.tokens) {
        if (token.frozen) continue;
        if (options.comments && token.kind == CXToken_Comment && removable(token.text)) {
            // Leave whitespace between adjacent tokens and retain physical lines.
            std::string replacement = " ";
            for (const auto c : token.text) {
                if (c == '\n' || c == '\r') replacement += c;
            }
            edits.replace(token.span, std::move(replacement));
            ++edits.result.comments;
        } else if (token.kind == CXToken_Comment) {
            token.frozen = true;
        } else if (options.literals && token.kind == CXToken_Literal) {
            std::string replacement;
            if (token.cursor.kind == CXCursor_IntegerLiteral) {
                replacement = integer(edits, token);
            } else if (token.cursor.kind == CXCursor_StringLiteral) {
                replacement = string_literal(token.text);
            }
            if (!replacement.empty() && replacement != token.text) {
                edits.replace(token.span, std::move(replacement));
                ++edits.result.literals;
            }
        }
    }
}

}  // namespace

std::string hex(std::uint64_t value) {
    char digits[16];
    const auto result = std::to_chars(digits, digits + sizeof(digits), value, 16);
    return {digits, result.ptr};
}

Rewrite::Rewrite(Syntax& tree, std::uint64_t seed)
    : syntax(tree), projected_size_(tree.source.size()), reserved_(tree.macro_names), random_(seed) {
    for (const auto& t : tree.tokens) {
        if (t.kind == CXToken_Identifier) reserved_.emplace(t.text);
    }
}

std::string Rewrite::name() {
    for (;;) {
        auto identifier = "v" + hex(random());
        if (reserved_.insert(identifier).second) return identifier;
    }
}

std::string Rewrite::render(Span span) const {
    if (span.end > syntax.source.size() || span.end < span.begin) throw std::runtime_error(overlap);
    auto it = edits_.lower_bound(span.begin);
    if (it != edits_.begin() && std::prev(it)->second.end > span.begin) {
        throw std::runtime_error(overlap);
    }
    std::string text;
    unsigned pos = span.begin;
    while (it != edits_.end() && it->first < span.end) {
        if (it->second.end > span.end) throw std::runtime_error(overlap);
        text.append(syntax.source, pos, it->first - pos);
        text += it->second.text;
        if (text.size() > output_limit) throw std::runtime_error("混淆结果超过 64 MiB");
        pos = it->second.end;
        ++it;
    }
    text.append(syntax.source, pos, span.end - pos);
    if (text.size() > output_limit) throw std::runtime_error("混淆结果超过 64 MiB");
    return text;
}

void Rewrite::replace(Span span, std::string replacement) {
    if (!span || span.end > syntax.source.size()) throw std::runtime_error(overlap);
    const auto first = edits_.lower_bound(span.begin);
    const auto last = edits_.lower_bound(span.end);
    if ((first != edits_.begin() && std::prev(first)->second.end > span.begin) ||
        (first != last && std::prev(last)->second.end > span.end)) {
        throw std::runtime_error(overlap);
    }
    // Charge the rendered size only once, even when a parent subsumes child
    // rewrites. Stop before a large input accumulates unbounded route tables.
    std::size_t previous = span.end - span.begin;
    for (auto it = first; it != last; ++it) {
        previous -= it->second.end - it->first;
        previous += it->second.text.size();
    }
    projected_size_ -= previous;
    if (replacement.size() > output_limit - projected_size_) {
        throw std::runtime_error("混淆结果超过 64 MiB，请降低 --cfg-depth 或减少变换");
    }
    projected_size_ += replacement.size();
    edits_.erase(first, last);
    edits_.emplace(span.begin, Change{span.end, std::move(replacement)});
}

}  // namespace cp::detail

namespace cp {

Result obfuscate(const std::filesystem::path& input, const std::filesystem::path& output,
                 const std::string& source, const Options& options) {
    Result result;
    std::vector<std::string> headers;
    {
        detail::Translation unit(input, source, options, false);
        headers = unit.included_files();
        detail::Syntax syntax(unit, input, source);
        detail::Rewrite edits(syntax, options.seed);
        if (options.rename) detail::rename_variables(edits);
        detail::rewrite_tokens(edits, options);
        if (options.cfg) detail::transform_flow(edits, options.cfg_depth);
        result = std::move(edits.result);
        result.source = edits.render({0, static_cast<unsigned>(source.size())});
    }
    if (result.source == source) {
        throw std::runtime_error("没有可安全改写的内容，请检查所选变换和预处理配置");
    }
    // Resolve quoted includes relative to the actual output path as a compiler would.
    detail::Translation validated(output, result.source, options, true);
    if (validated.included_files() != headers) {
        throw std::runtime_error("输入与输出解析到了不同的头文件，请将输出放在源文件的同一目录");
    }
    return result;
}

}  // namespace cp
