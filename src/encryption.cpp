#include "protector.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <memory>
#include <stdexcept>

namespace cp {
namespace {

// The format version fixes the algorithm and KDF cost. No parameters come
// from untrusted input. Authenticate the whole header as GCM associated data.
constexpr std::array<unsigned char, 7> magic{'C', 'P', 'R', 'O', 'T', 'E', 'C'};
constexpr unsigned char pbkdf2_version = 1;
constexpr unsigned char scrypt_version = 2;
constexpr unsigned char key_file_version = 3;
constexpr auto version_offset = magic.size();
constexpr auto salt_offset = version_offset + 1;
constexpr int salt_size = 16;
constexpr int nonce_size = 12;
constexpr int tag_size = 16;
constexpr int header_size = static_cast<int>(salt_offset) + salt_size + nonce_size;
constexpr auto scrypt_memory_limit = 192u * 1024 * 1024;
static_assert(header_size + tag_size == envelope_size);

template <std::size_t Size>
struct Secret {
    unsigned char bytes[Size]{};
    Secret() = default;
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    ~Secret() { OPENSSL_cleanse(bytes, sizeof(bytes)); }
};

using Key = Secret<32>;
using Header = std::array<unsigned char, header_size>;
using Context = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

void combine_keys(Key& key, const Bytes& key_file, const unsigned char* salt) {
    // v3 IKM = scrypt(password, salt) || raw key file. Exclude the info terminator.
    constexpr unsigned char info[] = "CodeProtector v3 AES-256-GCM";
    Secret<sizeof(key.bytes) + key_file_size> input;
    std::copy_n(key.bytes, sizeof(key.bytes), input.bytes);
    std::copy(key_file.begin(), key_file.end(), input.bytes + sizeof(key.bytes));
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    std::size_t size = sizeof(key.bytes);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_hkdf_mode(ctx.get(), EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND) != 1 ||
        EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) != 1 ||
        EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt, salt_size) != 1 ||
        EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), input.bytes, sizeof(input.bytes)) != 1 ||
        EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info, sizeof(info) - 1) != 1 ||
        EVP_PKEY_derive(ctx.get(), key.bytes, &size) != 1 || size != sizeof(key.bytes)) {
        throw std::runtime_error("无法从密码和密钥文件派生文件密钥");
    }
}

void derive_key(Key& key, const unsigned char* header, const std::string& password,
                const Bytes* key_file) {
    const auto version = header[version_offset];
    if (version == key_file_version) {
        if (!key_file || key_file->size() != key_file_size) {
            throw std::runtime_error("v3 格式需要 32 字节的密钥文件");
        }
    } else if (version != pbkdf2_version && version != scrypt_version) {
        throw std::runtime_error("密文格式、版本或长度无效");
    } else if (key_file) {
        throw std::runtime_error("v1 和 v2 格式不使用密钥文件");
    }

    const auto* salt = header + salt_offset;
    const int derived = version == pbkdf2_version
        ? PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                            salt, salt_size, 600'000, EVP_sha256(), sizeof(key.bytes), key.bytes)
        : EVP_PBE_scrypt(password.data(), password.size(), salt, salt_size,
                         1u << 17, 8, 1, scrypt_memory_limit, key.bytes, sizeof(key.bytes));
    if (derived != 1) {
        throw std::runtime_error("无法从密码派生文件密钥");
    }
    if (key_file) {
        combine_keys(key, *key_file, salt);
    }
}

Context init(const unsigned char* header, const Key& key, bool encrypting) {
    const auto* nonce = header + salt_offset + salt_size;
    Context ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int ignored = 0;
    if (!ctx || EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr,
                                  key.bytes, nonce, encrypting) != 1 ||
        EVP_CipherUpdate(ctx.get(), nullptr, &ignored, header, header_size) != 1) {
        throw std::runtime_error("无法初始化 AES-256-GCM");
    }
    return ctx;
}

Context init_decrypt(const Bytes& envelope, const Key& key) {
    auto ctx = init(envelope.data(), key, false);
    unsigned char tag[tag_size];
    std::copy_n(envelope.end() - tag_size, tag_size, tag);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, tag_size, tag) != 1) {
        throw std::runtime_error("无法设置 AES-256-GCM 认证标签");
    }
    return ctx;
}

// Reopen the completed envelope with a fresh GCM context and bounded scratch space.
void check_encryption(const Bytes& envelope, const Header& header, const Key& key,
                      const Bytes& data) {
    constexpr auto error = "加密自检失败";
    if (envelope.size() != data.size() + envelope_size ||
        CRYPTO_memcmp(header.data(), envelope.data(), header.size()) != 0) {
        throw std::runtime_error(error);
    }
    auto ctx = init_decrypt(envelope, key);
    constexpr std::size_t chunk_size = 64 * 1024;
    Secret<chunk_size + EVP_MAX_BLOCK_LENGTH> scratch;
    int mismatch = 0;
    for (std::size_t offset = 0; offset < data.size();) {
        const auto count = (std::min)(chunk_size, data.size() - offset);
        const auto* ciphertext = envelope.data() + header_size + offset;
        int written = 0;
        if (EVP_DecryptUpdate(ctx.get(), scratch.bytes, &written, ciphertext,
                              static_cast<int>(count)) != 1 || written != static_cast<int>(count)) {
            throw std::runtime_error(error);
        }
        mismatch |= CRYPTO_memcmp(scratch.bytes, data.data() + offset, count);
        offset += count;
    }
    int final_size = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), scratch.bytes, &final_size) != 1 ||
        final_size != 0 || mismatch != 0) {
        throw std::runtime_error(error);
    }
}

}  // namespace

void generate_key_file(Bytes& out) {
    if (!out.empty()) {
        OPENSSL_cleanse(out.data(), out.size());
    }
    out.resize(key_file_size);
    if (RAND_priv_bytes(out.data(), static_cast<int>(key_file_size)) != 1) {
        OPENSSL_cleanse(out.data(), out.size());
        out.clear();
        throw std::runtime_error("无法生成随机密钥文件");
    }
}

Bytes encrypt(const Bytes& data, const std::string& password, const Bytes* key_file) {
    if (data.size() > max_file_size) {
        throw std::runtime_error("原文件超过 256 MiB");
    }
    Header header{};
    std::copy(magic.begin(), magic.end(), header.begin());
    header[version_offset] = key_file ? key_file_version : scrypt_version;
    if (RAND_bytes(header.data() + salt_offset, salt_size + nonce_size) != 1) {
        throw std::runtime_error("无法生成随机盐和随机数");
    }

    // Derive the key before allocating the file-sized ciphertext buffer.
    Key key;
    derive_key(key, header.data(), password, key_file);
    auto ctx = init(header.data(), key, true);
    Bytes out(data.size() + envelope_size);
    std::copy(header.begin(), header.end(), out.begin());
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
    check_encryption(out, header, key, data);
    return out;
}

Bytes decrypt(const Bytes& envelope, const std::string& password, const Bytes* key_file) {
    if (envelope.size() < envelope_size || envelope.size() > max_file_size + envelope_size ||
        !std::equal(magic.begin(), magic.end(), envelope.begin())) {
        throw std::runtime_error("密文格式、版本或长度无效");
    }
    Key key;
    derive_key(key, envelope.data(), password, key_file);
    auto ctx = init_decrypt(envelope, key);
    const auto* ciphertext = envelope.data() + header_size;
    const auto length = envelope.size() - envelope_size;
    const int size = static_cast<int>(length);

    // Reserve space for Final even for an empty file. Never publish unverified bytes.
    Bytes plain(length + EVP_MAX_BLOCK_LENGTH);
    int written = 0, final_size = 0;
    if ((size && EVP_DecryptUpdate(ctx.get(), plain.data(), &written, ciphertext, size) != 1) ||
        written != size ||
        EVP_DecryptFinal_ex(ctx.get(), plain.data() + written, &final_size) != 1 ||
        final_size != 0) {
        OPENSSL_cleanse(plain.data(), plain.size());
        throw std::runtime_error("解密失败，密码或密钥文件不正确，或密文已被修改");
    }
    plain.resize(length);
    return plain;
}

}  // namespace cp
