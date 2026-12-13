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

Bytes encrypt(const Bytes& data, const std::string& password);
Bytes decrypt(const Bytes& envelope, const std::string& password);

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
