#include "rewrite.hpp"

#include <algorithm>
#include <charconv>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <iomanip>
#include <iterator>
#include <limits>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace cp::detail {
namespace {

constexpr auto overlap = "源码改写区间重叠，已停止写出";
constexpr std::size_t output_limit = 64u * 1024 * 1024;

bool is_alias(CXCursorKind kind) {
    return kind == CXCursor_TypeAliasDecl || kind == CXCursor_TypedefDecl;
}

bool is_template_parameter(CXCursorKind kind) {
    return kind == CXCursor_TemplateTypeParameter ||
           kind == CXCursor_NonTypeTemplateParameter ||
           kind == CXCursor_TemplateTemplateParameter;
}

bool is_enum_type(CXCursorKind kind) {
    return kind == CXCursor_EnumDecl;
}

bool is_label(CXCursorKind kind) {
    return kind == CXCursor_LabelStmt;
}

bool is_function_scope(CXCursor cursor) {
    switch (cursor.kind) {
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

bool within_function(CXCursor cursor) {
    for (auto current = cursor; !clang_Cursor_isNull(current);
         current = clang_getCursorSemanticParent(current)) {
        if (is_function_scope(current)) return true;
    }
    return false;
}

bool is_init_capture(CXCursor cursor, const Syntax& tree) {
    if (cursor.kind != CXCursor_VariableRef) return false;
    const auto declaration = clang_getCursorReferenced(cursor);
    return declaration.kind == CXCursor_VarDecl &&
           tree.location(declaration) == tree.location(cursor);
}

bool local(CXCursor cursor, const Syntax& tree, const Options& options) {
    if (is_alias(cursor.kind)) {
        if (!options.aliases) return false;
    } else if (cursor.kind == CXCursor_EnumConstantDecl) {
        if (!options.rename || clang_getCursorSemanticParent(cursor).kind != CXCursor_EnumDecl) {
            return false;
        }
    } else if (is_enum_type(cursor.kind)) {
        if (!options.rename) return false;
    } else if (is_template_parameter(cursor.kind)) {
        // Function template parameter names are local to the declaration.
        // Class template parameters remain part of the public type spelling.
        if (!options.rename || clang_getCursorSemanticParent(cursor).kind != CXCursor_FunctionTemplate) {
            return false;
        }
    } else if (is_label(cursor.kind)) {
        if (!options.rename) return false;
    } else if (is_init_capture(cursor, tree)) {
        if (!options.rename) return false;
    } else if (cursor.kind == CXCursor_UnexposedDecl) {
        if (!options.rename || !tree.bindings.count(tree.location(cursor))) return false;
    } else {
        if (!options.rename || (cursor.kind != CXCursor_ParmDecl &&
                                cursor.kind != CXCursor_VarDecl)) return false;
        const auto storage = clang_Cursor_getStorageClass(cursor);
        if (storage == CX_SC_Extern || storage == CX_SC_PrivateExtern) return false;
    }
    auto parent = clang_getCursorSemanticParent(cursor);
    if (cursor.kind == CXCursor_EnumConstantDecl) parent = clang_getCursorSemanticParent(parent);
    if (is_label(cursor.kind)) return within_function(parent);
    // An init-capture can only appear in a block-scope lambda, so its
    // declaration is necessarily local to a function even when libclang leaves
    // the LambdaExpr without a semantic parent.
    if (is_init_capture(cursor, tree)) return true;
    return is_function_scope(parent);
}

void rename_locals(Rewrite& edits, const Options& options) {
    const auto& tree = edits.syntax;
    // Declaration locations distinguish same-spelled locals in nested scopes.
    // Preserve a symbol if any use is outside the editable main file.
    struct Symbol {
        std::string name;
        std::vector<Span> occurrences;
        bool alias;
    };
    std::map<unsigned, Symbol> symbols;
    auto keep = options.keep;
    std::unordered_set<std::string> candidates;
    for (const auto& token : tree.tokens) {
        if (token.kind != CXToken_Identifier) continue;
        const auto c = token.cursor;
        if (token.frozen || clang_isInvalid(c.kind)) {
            keep.emplace(token.text);
        } else if (local(c, tree, options) && tree.location(c) == token.span.begin &&
                   spelling(c) == token.text && !tree.external_references.count(token.span.begin) &&
                   (is_init_capture(c, tree) || tree.extent(clang_getCursorSemanticParent(c)))) {
            if (is_alias(c.kind)) {
                // A typedef can also supply the name of an unnamed class or enum.
                for (const auto child : children(c)) {
                    if (child.kind == CXCursor_StructDecl || child.kind == CXCursor_ClassDecl ||
                        child.kind == CXCursor_EnumDecl || child.kind == CXCursor_UnionDecl) {
                        keep.emplace(token.text);
                    }
                }
            }
            symbols.emplace(token.span.begin,
                            Symbol{std::string(token.text), {token.span}, is_alias(c.kind)});
            candidates.emplace(token.text);
        }
    }
    for (const auto& token : tree.tokens) {
        if (token.kind != CXToken_Identifier || token.frozen) continue;
        const auto c = token.cursor;
        const auto ref = clang_getCursorReferenced(c);
        if ((c.kind == CXCursor_TypeRef &&
             (is_alias(ref.kind) || is_template_parameter(ref.kind) || is_enum_type(ref.kind))) ||
            (((c.kind == CXCursor_DeclRefExpr || c.kind == CXCursor_VariableRef ||
               c.kind == CXCursor_UnexposedExpr || c.kind == CXCursor_TemplateRef) &&
              (ref.kind == CXCursor_ParmDecl || ref.kind == CXCursor_VarDecl ||
               ref.kind == CXCursor_EnumConstantDecl || is_template_parameter(ref.kind) ||
               ref.kind == CXCursor_UnexposedDecl)) ||
             (c.kind == CXCursor_LabelRef && is_label(ref.kind)))) {
            auto found = symbols.find(tree.location(ref));
            if (found != symbols.end()) {
                if (token.text != found->second.name) keep.insert(found->second.name);
                else if (tree.location(ref) != token.span.begin) {
                    found->second.occurrences.push_back(token.span);
                }
            }
            continue;
        }
        // Some names (notably the RHS of a reference init-capture) get only a
        // surrounding LambdaExpr cursor. A missed use can legally rebind to a
        // global after renaming, so even a successful reparse is not enough.
        const std::string name(token.text);
        if (candidates.count(name) &&
            (tree.location(c) != token.span.begin ||
             (c.kind != CXCursor_LabelStmt && !clang_isDeclaration(c.kind) &&
              !clang_isDeclaration(ref.kind)))) {
            keep.insert(name);
        }
    }
    for (const auto& [offset, symbol] : symbols) {
        if (keep.count(symbol.name)) continue;
        const auto replacement = edits.name();
        for (const auto span : symbol.occurrences) edits.replace(span, replacement);
        if (symbol.alias) ++edits.result.aliases;
        else ++edits.result.symbols;
    }
}

std::string integer(Rewrite& edits, const Token& token) {
    // Clang 22 represents size_t and its signed counterpart with
    // PredefinedSugarType. libclang exposes the integer kind after desugaring.
    switch (clang_getCanonicalType(clang_getCursorType(token.cursor)).kind) {
    case CXType_Int:
    case CXType_UInt:
    case CXType_Long:
    case CXType_ULong:
    case CXType_LongLong:
    case CXType_ULongLong:
        break;
    default:
        return {};
    }
    std::string digits;
    for (const char c : token.text) {
        if (c != '\'') digits += c;
    }
    if (digits.empty()) return {};
    int base = digits.front() == '0' ? 8 : 10;
    const auto* begin = digits.data();
    const auto* end = begin + digits.size();
    if (digits.size() > 2 && digits.front() == '0') {
        if (digits[1] == 'x' || digits[1] == 'X') base = 16;
        if (digits[1] == 'b' || digits[1] == 'B') base = 2;
        if (base != 8) begin += 2;
    }
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(begin, end, value, base);
    if (parsed.ec != std::errc{}) return {};
    const std::string suffix(parsed.ptr, end);
    auto normalized = suffix;
    for (auto& c : normalized) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    if (!normalized.empty() && normalized != "u" && normalized != "l" &&
        normalized != "ll" && normalized != "ul" && normalized != "lu" &&
        normalized != "ull" && normalized != "llu" && normalized != "z" &&
        normalized != "uz" && normalized != "zu") return {};
    // Only a literal zero is a null pointer constant. Preserve its suffix too.
    if (value == 0) return (base == 16 ? "0b0" : "0x0") + suffix;
    // Large decimal literals and non-decimal literals have different candidate
    // types. Change only the low 15 bits, preserving all type thresholds and
    // the original suffix across both LP64 and LLP64 data models.
    const auto mask = 1 + edits.random() % 0x7fffu;
    const auto format = [&](std::uint64_t n) {
        return (base == 10 && value > 0x7fff ? std::to_string(n) : "0x" + hex(n)) + suffix;
    };
    return "(" + format(mask) + " ^ " + format(mask ^ value) + ")";
}

std::string quoted_literal(Rewrite& edits, std::string_view text, char quote) {
    // Keep the encoding prefix and a user-defined suffix. Skip raw strings,
    // multicharacter literals, complex escapes and non-ASCII text.
    const auto first = text.find(quote);
    if (first == text.npos || text.size() <= first + 2) return {};
    const auto prefix = text.substr(0, first);
    if (!prefix.empty() && prefix != "L" && prefix != "u" &&
        prefix != "U" && prefix != "u8") return {};

    std::size_t close = first + 1;
    for (; close < text.size(); ++close) {
        if (text[close] != '\\') {
            if (text[close] == quote) break;
            continue;
        }
        if (close + 1 >= text.size()) return {};
        ++close;
    }
    if (close >= text.size()) return {};
    if (quote == '\'' && close != first + 2 &&
        (close != first + 3 || text[first + 1] != '\\' ||
         std::string_view("'\"?\\abfnrtv").find(text[first + 2]) == std::string_view::npos)) {
        return {};
    }
    const auto suffix = text.substr(close + 1);
    if (!suffix.empty() && (suffix.front() != '_' ||
                            suffix.find_first_not_of("_abcdefghijklmnopqrstuvwxyz"
                                                     "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") !=
                                suffix.npos)) {
        return {};
    }
    std::string result(text.substr(0, first + 1));
    const auto escaped_value = [](char c) -> unsigned {
        switch (c) {
        case '\'': return 0x27;
        case '"': return 0x22;
        case '?': return 0x3f;
        case '\\': return 0x5c;
        case 'a': return 0x07;
        case 'b': return 0x08;
        case 'f': return 0x0c;
        case 'n': return 0x0a;
        case 'r': return 0x0d;
        case 't': return 0x09;
        case 'v': return 0x0b;
        default: return 0x100;
        }
    };
    const bool hexadecimal = (edits.random() & 1u) != 0;
    const auto append_escape = [&](unsigned value) {
        if (hexadecimal) {
            constexpr char digits[] = "0123456789abcdef";
            result += "\\x";
            result += digits[value >> 4];
            result += digits[value & 0xfu];
        } else {
            result += '\\';
            result += static_cast<char>('0' + (value >> 6));
            result += static_cast<char>('0' + ((value >> 3) & 7));
            result += static_cast<char>('0' + (value & 7));
        }
    };
    for (auto i = first + 1; i < close; ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        if (c == '\\') {
            if (i + 1 >= close) return {};
            if (std::string_view("'\"?\\abfnrtv").find(text[i + 1]) == std::string_view::npos) return {};
            append_escape(escaped_value(text[i + 1]));
            ++i;
        } else if (c >= 32 && c < 127 && text[i] != quote) {
            append_escape(c);
        } else {
            return {};
        }
    }
    result += text[close];
    result += suffix;
    return result;
}

std::string boolean_literal(Rewrite& edits, std::string_view text) {
    if (text != "true" && text != "false") return {};
    const auto mask = static_cast<unsigned>(1 + edits.random() % 0x7fffu);
    const auto value = text == "true" ? 1u : 0u;
    return "((0x" + hex(mask) + "u ^ 0x" + hex(mask ^ value) + "u) != 0u)";
}

std::string floating_literal(const Token& token) {
    std::string text(token.text);
    if (text.empty() || text.find('_') != text.npos) return {};
    char suffix = 0;
    if (text.back() == 'f' || text.back() == 'F' || text.back() == 'l' || text.back() == 'L') {
        suffix = text.back();
        text.pop_back();
    }
    text.erase(std::remove(text.begin(), text.end(), '\''), text.end());
    if (text.empty()) return {};

    errno = 0;
    char* end = nullptr;
    const auto value = std::strtold(text.c_str(), &end);
    if (end != text.data() + text.size() || errno == ERANGE || !std::isfinite(value)) return {};

    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << std::hexfloat;
    switch (clang_getCanonicalType(clang_getCursorType(token.cursor)).kind) {
    case CXType_Float:
        out << std::setprecision(std::numeric_limits<float>::max_digits10)
            << static_cast<float>(value);
        break;
    case CXType_Double:
        out << std::setprecision(std::numeric_limits<double>::max_digits10)
            << static_cast<double>(value);
        break;
    case CXType_LongDouble:
        out << std::setprecision(std::numeric_limits<long double>::max_digits10) << value;
        break;
    default:
        return {};
    }
    if (!out) return {};
    auto result = out.str();
    if (suffix) result += suffix;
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
        } else if (options.literals &&
                   (token.kind == CXToken_Literal ||
                    token.cursor.kind == CXCursor_CXXBoolLiteralExpr)) {
            std::string replacement;
            if (token.cursor.kind == CXCursor_IntegerLiteral) {
                replacement = integer(edits, token);
            } else if (token.cursor.kind == CXCursor_StringLiteral) {
                replacement = quoted_literal(edits, token.text, '"');
            } else if (token.cursor.kind == CXCursor_CharacterLiteral) {
                replacement = quoted_literal(edits, token.text, '\'');
            } else if (token.cursor.kind == CXCursor_CXXBoolLiteralExpr) {
                replacement = boolean_literal(edits, token.text);
            } else if (token.cursor.kind == CXCursor_FloatingLiteral) {
                replacement = floating_literal(token);
            } else if (token.cursor.kind == CXCursor_CallExpr) {
                // libclang annotates character and string user-defined literals
                // as a call expression spanning the complete literal and suffix.
                const auto quote_pos = token.text.find_first_of("\"'");
                if (quote_pos != token.text.npos) {
                    replacement = quoted_literal(edits, token.text, token.text[quote_pos]);
                }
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

Rewrite::Rewrite(Syntax& tree, const Options& options)
    : syntax(tree), projected_size_(tree.source.size()), reserved_(tree.macro_names),
      random_(options.seed) {
    reserved_.insert(options.keep.begin(), options.keep.end());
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
        detail::Translation unit(input, source, options, detail::Translation::Stage::input);
        headers = unit.included_files();
        detail::Syntax syntax(unit, input, source);
        detail::Rewrite edits(syntax, options);
        if (options.rename || options.aliases) detail::rename_locals(edits, options);
        detail::rewrite_tokens(edits, options);
        if (options.structure) detail::flatten_regions(edits, options.cfg_depth);
        if (options.cfg) detail::transform_flow(edits, options.cfg_depth);
        if (options.structure) detail::reorder_functions(edits);
        result = std::move(edits.result);
        result.source = edits.render({0, static_cast<unsigned>(source.size())});
    }
    detail::validate_output(output, result, options, headers);
    if (result.source == source) {
        throw std::runtime_error("没有可安全改写的内容，请检查所选变换和预处理配置");
    }
    return result;
}

}  // namespace cp
