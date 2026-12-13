#include "protector.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <memory>
#include <stdexcept>

namespace cp {
namespace {

// The format version fixes the algorithm and KDF cost. No parameters come
// from untrusted input. Authenticate the whole header as GCM associated data.
constexpr std::array<unsigned char, 8> magic{'C', 'P', 'R', 'O', 'T', 'E', 'C', 1};
constexpr int salt_size = 16;
constexpr int nonce_size = 12;
constexpr int tag_size = 16;
constexpr int header_size = static_cast<int>(magic.size()) + salt_size + nonce_size;
static_assert(header_size + tag_size == envelope_size);

struct Key {
    unsigned char bytes[32]{};
    ~Key() { OPENSSL_cleanse(bytes, sizeof(bytes)); }
};

using Context = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

Context init(const unsigned char* header, const std::string& password, bool encrypting) {
    const auto* salt = header + magic.size();
    const auto* nonce = salt + salt_size;
    Key key;
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                          salt, salt_size, 600'000, EVP_sha256(), sizeof(key.bytes),
                          key.bytes) != 1) {
        throw std::runtime_error("无法从密码派生文件密钥");
    }
    Context ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int ignored = 0;
    if (!ctx || EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr,
                                  key.bytes, nonce, encrypting) != 1 ||
        EVP_CipherUpdate(ctx.get(), nullptr, &ignored, header, header_size) != 1) {
        throw std::runtime_error("无法初始化 AES-256-GCM");
    }
    return ctx;
}

}  // namespace

Bytes encrypt(const Bytes& data, const std::string& password) {
    if (data.size() > max_file_size) {
        throw std::runtime_error("原文件超过 256 MiB");
    }
    Bytes out(data.size() + envelope_size);
    std::copy(magic.begin(), magic.end(), out.begin());
    if (RAND_bytes(out.data() + magic.size(), salt_size + nonce_size) != 1) {
        throw std::runtime_error("无法生成随机盐和随机数");
    }

    auto ctx = init(out.data(), password, true);
    auto* ciphertext = out.data() + header_size;
    const int size = static_cast<int>(data.size());
    int written = 0, final_size = 0;
    if ((size && EVP_EncryptUpdate(ctx.get(), ciphertext, &written, data.data(), size) != 1) ||
        written != size ||
        EVP_EncryptFinal_ex(ctx.get(), ciphertext + written, &final_size) != 1 ||
        final_size != 0 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, tag_size, ciphertext + size) != 1) {
        throw std::runtime_error("加密失败");
    }
    return out;
}

Bytes decrypt(const Bytes& envelope, const std::string& password) {
    if (envelope.size() < envelope_size || envelope.size() > max_file_size + envelope_size ||
        !std::equal(magic.begin(), magic.end(), envelope.begin())) {
        throw std::runtime_error("密文格式、版本或长度无效");
    }
    auto ctx = init(envelope.data(), password, false);
    const auto* ciphertext = envelope.data() + header_size;
    const auto length = envelope.size() - envelope_size;
    const int size = static_cast<int>(length);
    unsigned char tag[tag_size];
    std::copy_n(ciphertext + size, tag_size, tag);

    // Reserve space for Final even for an empty file. Never publish unverified bytes.
    Bytes plain(length + EVP_MAX_BLOCK_LENGTH);
    int written = 0, final_size = 0;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, tag_size, tag) != 1 ||
        (size && EVP_DecryptUpdate(ctx.get(), plain.data(), &written, ciphertext, size) != 1) ||
        written != size ||
        EVP_DecryptFinal_ex(ctx.get(), plain.data() + written, &final_size) != 1 ||
        final_size != 0) {
        OPENSSL_cleanse(plain.data(), plain.size());
        throw std::runtime_error("解密失败，密码不正确或密文已被修改");
    }
    plain.resize(length);
    return plain;
}

}  // namespace cp
