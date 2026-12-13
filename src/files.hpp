#pragma once

#include "protector.hpp"

#include <filesystem>

namespace cp {

Bytes read_file(const std::filesystem::path& path, std::size_t limit = max_file_size);
void save_file(const std::filesystem::path& path, const Bytes& data);
void save_keys(const std::filesystem::path& priv, const std::filesystem::path& pub,
               const KeyPair& keys);

}  // namespace cp
