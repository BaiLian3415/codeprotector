#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace cp {

inline constexpr unsigned default_cfg_depth = 8;
inline constexpr unsigned max_cfg_depth = 16;

struct Options {
    bool rename = true;
    bool cfg = true;
    bool literals = true;
    bool comments = true;
    unsigned cfg_depth = default_cfg_depth;
    std::uint64_t seed = 0;
    std::string standard = "c++17";
    std::vector<std::string> includes;
    std::vector<std::string> defines;
};

struct Result {
    std::string source;
    unsigned symbols = 0;
    unsigned regions = 0;
    unsigned literals = 0;
    unsigned comments = 0;
};

Result obfuscate(const std::filesystem::path& input, const std::filesystem::path& output,
                 const std::string& source, const Options& options);

}  // namespace cp
