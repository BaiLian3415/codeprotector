#include "parse.hpp"

#include <algorithm>
#include <exception>
#include <limits>
#include <stdexcept>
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
                         const Options& options, bool validating)
    : index_(clang_createIndex(0, 0), clang_disposeIndex),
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
        validating ? CXTranslationUnit_None : CXTranslationUnit_DetailedPreprocessingRecord, &raw);
    unit_.reset(raw);
    const std::string stage = validating ? "混淆结果检查失败" : "输入源码解析失败";
    if (status != CXError_Success || !unit_) {
        throw std::runtime_error(stage + "，请检查 libclang 和源文件路径");
    }
    for (unsigned i = 0, n = clang_getNumDiagnostics(raw); i < n; ++i) {
        std::unique_ptr<void, decltype(&clang_disposeDiagnostic)> diagnostic(
            clang_getDiagnostic(raw, i), clang_disposeDiagnostic);
        if (clang_getDiagnosticSeverity(diagnostic.get()) >= CXDiagnostic_Error) {
            const auto message = take(clang_formatDiagnostic(diagnostic.get(),
                                                              clang_defaultDiagnosticDisplayOptions()));
            throw std::runtime_error(stage + "，" + message);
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

unsigned Syntax::offset(CXSourceLocation loc) const {
    CXFile file = nullptr;
    unsigned off = 0;
    clang_getExpansionLocation(loc, &file, nullptr, nullptr, &off);
    return file && clang_File_isEqual(file, file_) ? off : missing;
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
    case CXCursor_MacroDefinition:
    case CXCursor_MacroExpansion:
    case CXCursor_InclusionDirective:
    case CXCursor_PreprocessingDirective:
        freeze(extent(c));
        break;
    case CXCursor_DeclRefExpr:
    case CXCursor_VariableRef:
        // A macro or an included fragment can read a local without spelling it
        // anywhere in the main file after the declaration.
        if (!clang_Location_isFromMainFile(clang_getCursorLocation(c))) {
            const auto target = location(clang_getCursorReferenced(c));
            if (target != missing) external_references.insert(target);
        }
        break;
    case CXCursor_CompoundStmt:
    case CXCursor_IfStmt:
    case CXCursor_WhileStmt:
    case CXCursor_ForStmt:
    case CXCursor_DoStmt:
        statements.push_back({c, c.kind == CXCursor_CompoundStmt &&
                                (clang_isDeclaration(parent.kind) || parent.kind == CXCursor_LambdaExpr)});
        break;
    default:
        break;
    }
}

Syntax::Syntax(const Translation& unit, const fs::path& path, const std::string& text)
    : source(text), file_(clang_getFile(unit.get(), path.u8string().c_str())) {
    if (!file_) throw std::runtime_error("无法定位主源文件");
    const auto tu = unit.get();
    const auto first = clang_getLocationForOffset(tu, file_, 0);
    const auto last = clang_getLocationForOffset(tu, file_, static_cast<unsigned>(source.size()));
    TokenList raw{tu};
    clang_tokenize(tu, clang_getRange(first, last), &raw.data, &raw.size);
    if (raw.size > 1'000'000) throw std::runtime_error("源文件的词法单元超过 100 万个");
    std::vector<CXCursor> cursors(raw.size);
    if (raw.size) clang_annotateTokens(tu, raw.data, raw.size, cursors.data());
    tokens.reserve(raw.size);
    for (unsigned i = 0; i < raw.size; ++i) {
        const auto range = clang_getTokenExtent(tu, raw.data[i]);
        const auto begin = offset(clang_getRangeStart(range));
        const auto end = offset(clang_getRangeEnd(range));
        if (begin >= end || end > source.size() || (!tokens.empty() && begin < tokens.back().span.end)) {
            throw std::runtime_error("无法定位源文件中的词法单元");
        }
        auto spelling = std::string_view(source).substr(begin, end - begin);
        tokens.push_back({{begin, end}, spelling, clang_getTokenKind(raw.data[i]), cursors[i]});
    }

    std::unique_ptr<CXSourceRangeList, decltype(&clang_disposeSourceRangeList)> skipped(
        clang_getSkippedRanges(tu, file_), clang_disposeSourceRangeList);
    if (skipped) {
        for (unsigned i = 0; i < skipped->count; ++i) {
            const auto range = skipped->ranges[i];
            freeze({offset(clang_getRangeStart(range)), offset(clang_getRangeEnd(range))});
        }
    }
    for (const auto& t : tokens) {
        if (!t.frozen && (t.text == "#" || t.text == "%:")) {
            freeze({t.span.begin, directive_end(source, t.span.begin)});
        }
    }
    visit(clang_getTranslationUnitCursor(tu), [&](CXCursor c, CXCursor parent) {
        if (c.kind == CXCursor_MacroDefinition) macro_names.insert(spelling(c));
        if (location(c) != missing) {
            inspect(c, parent);
        } else if (parent.kind == CXCursor_TranslationUnit) {
            // Skip unrelated top-level header declarations. Within a main-file
            // function, walk non-editable children to find uses inside #include.
            return CXChildVisit_Continue;
        } else if (c.kind == CXCursor_DeclRefExpr || c.kind == CXCursor_VariableRef) {
            inspect(c, parent);
        }
        return CXChildVisit_Recurse;
    });
}

}  // namespace cp::detail
