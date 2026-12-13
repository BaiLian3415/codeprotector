#pragma once

#include <filesystem>
#include <string>

namespace cp {

std::string read_source(const std::filesystem::path& path);
void require_unchanged(const std::filesystem::path& path, const std::string& expected);
void save_source(const std::filesystem::path& path, const std::string& source);

}  // namespace cp
