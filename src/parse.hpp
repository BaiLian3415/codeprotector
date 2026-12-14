#pragma once

#include "protector.hpp"

#include <clang-c/Index.h>

#include <memory>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace cp::detail {

struct Span {
    unsigned begin = 0;
    unsigned end = 0;

    explicit operator bool() const { return begin < end; }
};

struct Token {
    Span span;
    std::string_view text;
    CXTokenKind kind;
    CXCursor cursor;
    bool frozen = false;
    bool grouped = false;
};

struct FlowSite {
    CXCursor cursor;
    bool allow_single;
};

class Translation {
public:
    enum class Stage { input, compact, validate };
    Translation(const std::filesystem::path& path, const std::string& source,
                const Options& options, Stage stage);
    CXTranslationUnit get() const { return unit_.get(); }
    Stage stage() const { return stage_; }
    std::vector<std::string> included_files() const;

private:
    Stage stage_;
    std::unique_ptr<void, decltype(&clang_disposeIndex)> index_;
    std::unique_ptr<CXTranslationUnitImpl, decltype(&clang_disposeTranslationUnit)> unit_;
};

void validate_output(const std::filesystem::path& path, Result& result, const Options& options,
                     const std::vector<std::string>& headers);

std::string spelling(CXCursor cursor);
std::vector<CXCursor> children(CXCursor parent);

// All offsets are byte offsets in the original main file. A frozen token belongs
// to a macro, a directive or an inactive region and cannot be edited or moved.
class Syntax {
public:
    Syntax(const Translation& unit, const std::filesystem::path& path, const std::string& source);
    unsigned location(CXCursor cursor) const;
    Span extent(CXCursor cursor) const;
    std::size_t lower_bound(unsigned offset) const;

    const std::string& source;
    std::vector<Token> tokens;
    std::vector<FlowSite> statements;
    std::vector<CXCursor> functions;
    std::unordered_set<unsigned> bindings;
    std::unordered_set<unsigned> external_references;
    std::unordered_set<std::string> macro_names;

private:
    CXFile file_;
    unsigned offset(CXSourceLocation loc) const;
    void freeze(Span span);
    void inspect(CXCursor cursor, CXCursor parent);
};

}  // namespace cp::detail
