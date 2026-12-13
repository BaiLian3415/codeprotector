#pragma once

#include "protector.hpp"

#include <filesystem>

namespace cp {

enum class OutputAccess { standard, owner_only };

Bytes read_file(const std::filesystem::path& path, std::size_t limit = max_file_size);
void require_unchanged(const std::filesystem::path& path, const Bytes& expected);
void save_file(const std::filesystem::path& path, const Bytes& data,
               OutputAccess access = OutputAccess::standard);
void save_keys(const std::filesystem::path& priv, const std::filesystem::path& pub,
               const KeyPair& keys);

}  // namespace cp
