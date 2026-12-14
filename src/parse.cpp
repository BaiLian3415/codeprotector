#include "parse.hpp"

#include <algorithm>
#include <exception>
#include <limits>
#include <stdexcept>
#include <unordered_map>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#endif

namespace cp::detail {
namespace {
namespace fs = std::filesystem;
constexpr unsigned missing = (std::numeric_limits<unsigned>::max)();

std::string take(CXString value) {
    const char* p = clang_getCString(value);
    std::string result = p ? p : "";
    clang_disposeString(value);
    return result;
}

std::string resource_dir() {
#ifdef _WIN32
    std::wstring path(32768, L'\0');
    const auto n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (!n || n >= path.size()) {
        throw std::runtime_error("无法定位 Clang 资源目录");
    }
    path.resize(n);
    return (fs::path(path).parent_path() / "clang-resource").u8string();
#else
    return CP_RESOURCE_DIR;
#endif
}

// Keep C++ exceptions on our side of the libclang callback boundary.
template <class Visitor>
void visit(CXCursor parent, Visitor visitor) {
    struct Context {
        Visitor& fn;
        std::exception_ptr error;
    } data{visitor, {}};
    clang_visitChildren(parent, [](CXCursor cursor, CXCursor owner, CXClientData opaque) {
        auto& context = *static_cast<Context*>(opaque);
        try {
            return context.fn(cursor, owner);
        } catch (...) {
            context.error = std::current_exception();
            return CXChildVisit_Break;
        }
    }, &data);
    if (data.error) std::rethrow_exception(data.error);
}

struct TokenList {
    CXTranslationUnit unit;
    CXToken* data = nullptr;
    unsigned size = 0;
    TokenList(CXTranslationUnit tu, CXFile file, unsigned length) : unit(tu) {
        const auto first = clang_getLocationForOffset(unit, file, 0);
        const auto last = clang_getLocationForOffset(unit, file, length);
        clang_tokenize(unit, clang_getRange(first, last), &data, &size);
    }
    TokenList(const TokenList&) = delete;
    TokenList& operator=(const TokenList&) = delete;
    ~TokenList() { if (data) clang_disposeTokens(unit, data, size); }
};

unsigned directive_end(const std::string& source, unsigned start) {
    for (auto line = start;;) {
        const auto nl = source.find('\n', line);
        if (nl == std::string::npos) return static_cast<unsigned>(source.size());
        auto end = nl;
        while (end > line && (source[end - 1] == '\r' || source[end - 1] == ' ' ||
                              source[end - 1] == '\t')) --end;
        if (end == line || source[end - 1] != '\\') return static_cast<unsigned>(nl);
        line = static_cast<unsigned>(nl + 1);
    }
}

}  // namespace

Translation::Translation(const fs::path& path, const std::string& source,
                         const Options& options, Stage stage)
    : stage_(stage), index_(clang_createIndex(0, 0), clang_disposeIndex),
      unit_(nullptr, clang_disposeTranslationUnit) {
    if (!index_) throw std::runtime_error("无法初始化 libclang");
    // No shell invocation or arbitrary compiler options. Parse the supplied bytes
    // rather than rereading the path, including for the not-yet-published output.
    const auto filename = path.u8string();
    CXUnsavedFile main_file{filename.c_str(), source.data(), static_cast<unsigned long>(source.size())};
    std::vector<std::string> flags{"-x", "c++", "-std=" + options.standard,
                                   "-resource-dir=" + resource_dir(), "-fsyntax-only",
                                   "-fno-delayed-template-parsing", "-ferror-limit=8"};
    for (const auto& dir : options.includes) flags.push_back("-I" + dir);
    for (const auto& def : options.defines) flags.push_back("-D" + def);
    std::vector<const char*> argv;
    for (const auto& flag : flags) argv.push_back(flag.c_str());

    CXTranslationUnit raw = nullptr;
    const auto status = clang_parseTranslationUnit2(
        index_.get(), filename.c_str(), argv.data(), static_cast<int>(argv.size()), &main_file, 1,
        stage == Stage::validate ? CXTranslationUnit_None : CXTranslationUnit_DetailedPreprocessingRecord,
        &raw);
    unit_.reset(raw);
    const std::string message_prefix = stage == Stage::input ? "输入源码解析失败" : "混淆结果检查失败";
    if (status != CXError_Success || !unit_) {
        throw std::runtime_error(message_prefix + "，请检查 libclang 和源文件路径");
    }
    for (unsigned i = 0, n = clang_getNumDiagnostics(raw); i < n; ++i) {
        std::unique_ptr<void, decltype(&clang_disposeDiagnostic)> diagnostic(
            clang_getDiagnostic(raw, i), clang_disposeDiagnostic);
        if (clang_getDiagnosticSeverity(diagnostic.get()) >= CXDiagnostic_Error) {
            const auto message = take(clang_formatDiagnostic(diagnostic.get(),
                                                              clang_defaultDiagnosticDisplayOptions()));
            throw std::runtime_error(message_prefix + "，" + message);
        }
    }
}

std::vector<std::string> Translation::included_files() const {
    // A quoted include may silently bind to a different, equally valid header
    // when the output lives in another directory. Check actual resolutions.
    struct Files {
        std::vector<std::string> paths;
        std::exception_ptr error;
    } files;
    clang_getInclusions(get(), [](CXFile file, CXSourceLocation*, unsigned depth, CXClientData data) {
        auto& result = *static_cast<Files*>(data);
        if (!depth || result.error) return;
        try {
            auto path = take(clang_File_tryGetRealPathName(file));
            if (path.empty()) path = take(clang_getFileName(file));
            result.paths.push_back(std::move(path));
        } catch (...) {
            result.error = std::current_exception();
        }
    }, &files);
    if (files.error) std::rethrow_exception(files.error);
    return files.paths;
}

std::string spelling(CXCursor cursor) {
    return take(clang_getCursorSpelling(cursor));
}

std::vector<CXCursor> children(CXCursor parent) {
    std::vector<CXCursor> result;
    visit(parent, [&](CXCursor c, CXCursor) {
        result.push_back(c);
        return CXChildVisit_Continue;
    });
    return result;
}

static unsigned file_offset(CXSourceLocation loc, CXFile expected) {
    CXFile file = nullptr;
    unsigned off = 0;
    clang_getExpansionLocation(loc, &file, nullptr, nullptr, &off);
    return file && clang_File_isEqual(file, expected) ? off : missing;
}

unsigned Syntax::offset(CXSourceLocation loc) const {
    return file_offset(loc, file_);
}

unsigned Syntax::location(CXCursor cursor) const {
    return offset(clang_getCursorLocation(cursor));
}

Span Syntax::extent(CXCursor cursor) const {
    const auto range = clang_getCursorExtent(cursor);
    const auto begin = offset(clang_getRangeStart(range));
    const auto end = offset(clang_getRangeEnd(range));
    if (begin >= end || end > source.size()) return {};
    return {begin, end};
}

std::size_t Syntax::lower_bound(unsigned pos) const {
    const auto it = std::lower_bound(tokens.begin(), tokens.end(), pos,
                                     [](const Token& t, unsigned key) { return t.span.begin < key; });
    return static_cast<std::size_t>(it - tokens.begin());
}

void Syntax::freeze(Span span) {
    if (!span) return;
    for (auto i = lower_bound(span.begin); i < tokens.size() && tokens[i].span.begin < span.end; ++i) {
        tokens[i].frozen = true;
    }
}

void Syntax::inspect(CXCursor c, CXCursor parent) {
    switch (c.kind) {
    case CXCursor_FunctionDecl:
        if ((parent.kind == CXCursor_TranslationUnit || parent.kind == CXCursor_Namespace) &&
            clang_isCursorDefinition(c) && clang_equalCursors(parent, clang_getCursorSemanticParent(c))) {
            functions.push_back(c);
        }
        break;
    case CXCursor_MacroDefinition:
    case CXCursor_MacroExpansion:
    case CXCursor_InclusionDirective:
    case CXCursor_PreprocessingDirective:
        freeze(extent(c));
        break;
    case CXCursor_StringLiteral:
        // A static_assert message is an unevaluated string. Numeric escapes
        // are forbidden, including in every token of a concatenated message.
        if (parent.kind == CXCursor_StaticAssert) freeze(extent(c));
        break;
    case CXCursor_DeclRefExpr:
    case CXCursor_VariableRef:
    case CXCursor_TypeRef:
        // A macro or an included fragment can read a local without spelling it
        // anywhere in the main file after the declaration.
        if (!clang_Location_isFromMainFile(clang_getCursorLocation(c))) {
            const auto target = location(clang_getCursorReferenced(c));
            if (target != missing) external_references.insert(target);
        }
        break;
    case CXCursor_UnexposedDecl:
        // libclang reports both a structured binding and its individual
        // names as unexposed declarations. Only trust a child of the list.
        if (parent.kind == CXCursor_UnexposedDecl) {
            const auto bracket = location(parent);
            const auto name = location(c);
            const auto span = extent(c);
            if (bracket < name && span && span.begin == name && source[bracket] == '[') {
                bindings.insert(name);
            }
        }
        break;
    case CXCursor_CompoundStmt:
    case CXCursor_SwitchStmt:
    case CXCursor_IfStmt:
    case CXCursor_WhileStmt:
    case CXCursor_ForStmt:
    case CXCursor_CXXForRangeStmt:
    case CXCursor_DoStmt:
        statements.push_back({c, c.kind == CXCursor_CompoundStmt &&
                                (clang_isDeclaration(parent.kind) || parent.kind == CXCursor_LambdaExpr ||
                                 parent.kind == CXCursor_CXXForRangeStmt || parent.kind == CXCursor_ForStmt)});
        break;
    default:
        break;
    }
}

Syntax::Syntax(const Translation& unit, const fs::path& path, const std::string& text)
    : source(text), file_(clang_getFile(unit.get(), path.u8string().c_str())) {
    if (!file_) throw std::runtime_error("无法定位主源文件");
    const auto tu = unit.get();
    TokenList raw(tu, file_, static_cast<unsigned>(source.size()));
    const bool spacing = unit.stage() == Translation::Stage::compact;
    if (raw.size > 1'000'000) {
        throw std::runtime_error(spacing ? "压缩前的输出超过 100 万个词法单元，请移除 --compact" :
                                           "源文件的词法单元超过 100 万个");
    }
    // Spacing only needs token boundaries and preprocessing ranges. Avoid
    // annotating every generated state and walking the entire expanded AST.
    std::vector<CXCursor> cursors(spacing ? 0u : raw.size);
    if (!cursors.empty()) clang_annotateTokens(tu, raw.data, raw.size, cursors.data());
    const auto empty = clang_getNullCursor();
    tokens.reserve(raw.size);
    for (unsigned i = 0; i < raw.size; ++i) {
        const auto range = clang_getTokenExtent(tu, raw.data[i]);
        const auto begin = offset(clang_getRangeStart(range));
        const auto end = offset(clang_getRangeEnd(range));
        if (begin >= end || end > source.size() || (!tokens.empty() && begin < tokens.back().span.end)) {
            throw std::runtime_error("无法定位源文件中的词法单元");
        }
        auto spelling = std::string_view(source).substr(begin, end - begin);
        tokens.push_back({{begin, end}, spelling, clang_getTokenKind(raw.data[i]),
                          spacing ? empty : cursors[i]});
    }

    std::unique_ptr<CXSourceRangeList, decltype(&clang_disposeSourceRangeList)> skipped(
        clang_getSkippedRanges(tu, file_), clang_disposeSourceRangeList);
    if (skipped) {
        for (unsigned i = 0; i < skipped->count; ++i) {
            const auto range = skipped->ranges[i];
            freeze({offset(clang_getRangeStart(range)), offset(clang_getRangeEnd(range))});
        }
    }
    // With both an init-statement and a declared condition libclang can
    // annotate all initializer names as the surrounding statement. Recover
    // only exact declaration or reference locations exposed by the AST.
    std::unordered_map<unsigned, Token*> initializers;
    for (auto& t : tokens) {
        if (!t.frozen && (t.text == "#" || t.text == "%:")) {
            freeze({t.span.begin, directive_end(source, t.span.begin)});
        }
        if (!t.frozen && t.kind == CXToken_Identifier &&
            (t.cursor.kind == CXCursor_IfStmt || t.cursor.kind == CXCursor_SwitchStmt ||
             t.cursor.kind == CXCursor_ForStmt)) {
            initializers.emplace(t.span.begin, &t);
        }
    }
    const auto recover = [&](CXCursor c, unsigned pos) {
        const auto it = initializers.find(pos);
        if (it == initializers.end() || it->second->frozen ||
            !clang_Location_isFromMainFile(clang_getCursorLocation(c))) return;
        auto& token = *it->second;
        const bool reference = c.kind == CXCursor_DeclRefExpr || c.kind == CXCursor_TypeRef;
        if (reference) {
            const auto span = extent(c);
            if (span.begin != pos || span.end != token.span.end) return;
        } else if (c.kind != CXCursor_VarDecl && c.kind != CXCursor_TypedefDecl &&
                   c.kind != CXCursor_TypeAliasDecl && c.kind != CXCursor_UnexposedDecl) return;
        if (spelling(reference ? clang_getCursorReferenced(c) : c) != token.text) return;
        token.cursor = c;
        initializers.erase(it);
    };
    visit(clang_getTranslationUnitCursor(tu), [&](CXCursor c, CXCursor parent) {
        if (spacing) {
            if (clang_isPreprocessing(c.kind) && location(c) != missing) inspect(c, parent);
            return CXChildVisit_Continue;
        }
        if (c.kind == CXCursor_MacroDefinition) macro_names.insert(spelling(c));
        const auto pos = location(c);
        if (pos != missing) {
            if (!initializers.empty()) {
                recover(c, pos);
                if (c.kind == CXCursor_DeclRefExpr || c.kind == CXCursor_TypeRef) {
                    const auto declaration = clang_getCursorReferenced(c);
                    recover(declaration, location(declaration));
                }
            }
            inspect(c, parent);
        } else if (parent.kind == CXCursor_TranslationUnit) {
            // Skip unrelated top-level header declarations. Within a main-file
            // function, walk non-editable children to find uses inside #include.
            return CXChildVisit_Continue;
        } else if (c.kind == CXCursor_DeclRefExpr || c.kind == CXCursor_VariableRef ||
                   c.kind == CXCursor_TypeRef) {
            inspect(c, parent);
        }
        return CXChildVisit_Recurse;
    });
}

namespace {

bool need_space(const Token& left, const Token& right) {
    // Avoid joining words, literal prefixes and suffixes, operators, comment
    // openers, digraphs and pp-numbers such as "0x1e + 2".
    const bool a = left.kind == CXToken_Punctuation;
    const bool b = right.kind == CXToken_Punctuation;
    if (!a && !b) return true;
    if (a && b) {
        const auto delimiter = [](std::string_view s) {
            return s.size() == 1 && std::string_view("(){}[],;").find(s[0]) != s.npos;
        };
        return !delimiter(left.text) && !delimiter(right.text);
    }
    if (left.kind == CXToken_Literal) {
        if (right.text.front() == '.') return true;
        if ((right.text.front() == '+' || right.text.front() == '-') &&
            std::string_view("eEpP").find(left.text.back()) != left.text.npos) return true;
    }
    return right.kind == CXToken_Literal && left.text.back() == '.';
}

void compact(const Syntax& syntax, std::string& output, std::vector<Span>& expected) {
    const auto source = std::string_view(syntax.source);
    output.reserve(source.size());
    expected.reserve(syntax.tokens.size());
    unsigned pos = 0;
    const Token* left = nullptr;
    for (const auto& token : syntax.tokens) {
        const auto gap = source.substr(pos, token.span.begin - pos);
        if (left && !gap.empty() && !left->frozen && !token.frozen &&
            left->kind != CXToken_Comment && token.kind != CXToken_Comment &&
            gap.find_first_not_of(" \t") == gap.npos) {
            if (need_space(*left, token)) output += ' ';
        } else {
            output += gap;
        }
        const auto start = static_cast<unsigned>(output.size());
        output += token.text;
        expected.push_back({start, static_cast<unsigned>(output.size())});
        pos = token.span.end;
        left = &token;
    }
    output += source.substr(pos);
}

void check_boundaries(const Translation& unit, const fs::path& path, unsigned size,
                      const std::vector<Span>& expected) {
    // Every token was copied byte for byte. Verify that re-lexing still finds
    // exactly those boundaries, including tokens in unused preprocessor arms.
    constexpr auto failure = "空白压缩改变了词法单元边界，请移除 --compact";
    const auto tu = unit.get();
    const auto file = clang_getFile(tu, path.u8string().c_str());
    if (!file) throw std::runtime_error(failure);
    TokenList raw(tu, file, size);
    if (raw.size != expected.size()) throw std::runtime_error(failure);
    for (unsigned i = 0; i < raw.size; ++i) {
        const auto range = clang_getTokenExtent(tu, raw.data[i]);
        if (file_offset(clang_getRangeStart(range), file) != expected[i].begin ||
            file_offset(clang_getRangeEnd(range), file) != expected[i].end) {
            throw std::runtime_error(failure);
        }
    }
}

}  // namespace

void validate_output(const fs::path& path, Result& result, const Options& options,
                     const std::vector<std::string>& headers) {
    // Quoted includes must resolve relative to the actual output location.
    const auto check_headers = [&](const Translation& unit) {
        if (unit.included_files() != headers) {
            throw std::runtime_error("输入与输出解析到了不同的头文件，请将输出放在源文件的同一目录");
        }
    };
    std::vector<Span> expected;
    if (options.compact) {
        std::string before;
        before.swap(result.source);
        Translation unit(path, before, options, Translation::Stage::compact);
        check_headers(unit);
        Syntax syntax(unit, path, before);
        compact(syntax, result.source, expected);
        result.compacted_bytes = before.size() - result.source.size();
        if (!result.compacted_bytes) return;
    }
    Translation validated(path, result.source, options, Translation::Stage::validate);
    check_headers(validated);
    if (options.compact) {
        check_boundaries(validated, path, static_cast<unsigned>(result.source.size()), expected);
    }
}

}  // namespace cp::detail
