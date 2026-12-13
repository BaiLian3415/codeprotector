#pragma once

#include <cstddef>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace cp {

using Bytes = std::vector<unsigned char>;
constexpr std::size_t max_file_size = 256u * 1024 * 1024;
constexpr std::size_t envelope_size = 8 + 16 + 12 + 16;  // format ID, salt, nonce, tag
constexpr std::size_t key_file_size = 32;

void generate_key_file(Bytes& out);
Bytes encrypt(const Bytes& data, const std::string& password, const Bytes* key_file = nullptr);
Bytes decrypt(const Bytes& envelope, const std::string& password, const Bytes* key_file = nullptr);

struct KeyPair {
    Bytes private_pem;
    Bytes public_pem;
};

class SigningKeyMismatch : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

KeyPair generate_keys(const std::string& password);
Bytes sign(const Bytes& data, const Bytes& private_pem, const std::string& password,
           const std::optional<std::string>& expected_fingerprint = std::nullopt);
std::string fingerprint(const Bytes& public_pem);
bool verify(const Bytes& data, const Bytes& public_pem, const Bytes& signature,
            const std::string& expected_fingerprint = {});

}  // namespace cp
