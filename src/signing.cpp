#include "protector.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include <climits>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace cp {
namespace {

constexpr std::size_t signature_size = 64;
constexpr auto kdf_error = "私钥 KDF 参数无效或超出资源限制";
constexpr std::uint64_t max_iterations = 5'000'000;
constexpr std::uint64_t max_scrypt_work = 1u << 22;
constexpr std::uint64_t max_scrypt_memory = 32u * 1024 * 1024;
constexpr int max_scrypt_salt = 1024;

template <typename T, typename D>
auto checked(T* ptr, D deleter, const char* error) {
    if (!ptr) {
        throw std::runtime_error(error);
    }
    return std::unique_ptr<T, D>(ptr, deleter);
}

// OpenSSL's PEM readers can skip a preamble or stop after the first key.
auto pem_input(const Bytes& pem, const char* label) {
    if (pem.empty() || pem.size() > INT_MAX) {
        throw std::runtime_error("密钥文件大小无效");
    }
    std::string_view text(reinterpret_cast<const char*>(pem.data()), pem.size());
    constexpr auto whitespace = " \t\r\n";
    const auto first = text.find_first_not_of(whitespace);
    if (first == std::string_view::npos) {
        throw std::runtime_error("密钥文件为空");
    }
    text.remove_prefix(first);
    text = text.substr(0, text.find_last_not_of(whitespace) + 1);
    const auto begin = std::string("-----BEGIN ") + label + "-----";
    const auto end = std::string("-----END ") + label + "-----";
    // A Base64 body cannot contain a hyphen or another PEM boundary.
    if (text.size() <= begin.size() + end.size() || text.substr(0, begin.size()) != begin ||
        text.substr(text.size() - end.size()) != end ||
        text.find('-', begin.size()) != text.size() - end.size() ||
        text.find('\0') != std::string_view::npos) {
        throw std::runtime_error("密钥文件须仅包含一个对应类型的 PEM 块");
    }
    return checked(BIO_new_mem_buf(text.data(), static_cast<int>(text.size())),
                   BIO_free, "无法读取密钥");
}

Bytes bio_bytes(BIO* bio) {
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    if (size <= 0) {
        throw std::runtime_error("无法导出密钥");
    }
    return Bytes(data, data + size);
}

// Reject unexpected PEM-level encryption without triggering an OpenSSL prompt.
int no_prompt(char*, int, int, void*) {
    return -1;
}

template <typename Decode, typename Free>
auto read_pem_key(const Bytes& pem, const char* label, Decode decode, Free free_key) {
    auto bio = pem_input(pem, label);
    unsigned char* raw = nullptr;
    long size = 0;
    if (PEM_bytes_read_bio(&raw, &size, nullptr, label, bio.get(), no_prompt, nullptr) != 1) {
        throw std::runtime_error("无法读取 PEM 密钥");
    }
    const auto free_der = [](unsigned char* data) { OPENSSL_free(data); };
    const std::unique_ptr<unsigned char, decltype(free_der)> der(raw, free_der);
    const unsigned char* cursor = der.get();
    auto key = checked(decode(nullptr, &cursor, size), free_key, "无法解析密钥");
    if (cursor != der.get() + size) {
        throw std::runtime_error("密钥编码中包含多余数据");
    }
    return key;
}

auto read_public_key(const Bytes& pem) {
    auto key = read_pem_key(pem, PEM_STRING_PUBLIC, d2i_PUBKEY, EVP_PKEY_free);
    if (EVP_PKEY_is_a(key.get(), "ED25519") != 1) {
        throw std::runtime_error("需要 Ed25519 公钥");
    }
    return key;
}

template <typename T>
auto pbe_params(const X509_ALGOR* algorithm, const ASN1_ITEM* type, void (*deleter)(T*)) {
    auto* params = static_cast<T*>(ASN1_TYPE_unpack_sequence(type, algorithm->parameter));
    return checked(params, deleter, kdf_error);
}

std::uint64_t positive_integer(const ASN1_INTEGER* value) {
    std::uint64_t result = 0;
    if (!value || ASN1_INTEGER_get_uint64(&result, value) != 1 || result == 0) {
        throw std::runtime_error(kdf_error);
    }
    return result;
}

void check_iterations(const ASN1_INTEGER* value) {
    if (positive_integer(value) > max_iterations) {
        throw std::runtime_error(kdf_error);
    }
}

// PKCS#8 stores its own work factors. Check them before invoking the password KDF.
void check_private_key_cost(const X509_SIG* encrypted) {
    const X509_ALGOR* algorithm = nullptr;
    X509_SIG_get0(encrypted, &algorithm, nullptr);
    if (OBJ_obj2nid(algorithm->algorithm) != NID_pbes2) {
        // Legacy PKCS#5 and PKCS#12 encryption schemes use PBEPARAM.
        const auto pbe = pbe_params(algorithm, ASN1_ITEM_rptr(PBEPARAM), PBEPARAM_free);
        check_iterations(pbe->iter);
        return;
    }

    const auto pbe = pbe_params(algorithm, ASN1_ITEM_rptr(PBE2PARAM), PBE2PARAM_free);
    const auto* kdf = pbe->keyfunc;
    const int id = OBJ_obj2nid(kdf->algorithm);
    if (id == NID_id_pbkdf2) {
        const auto params = pbe_params(kdf, ASN1_ITEM_rptr(PBKDF2PARAM), PBKDF2PARAM_free);
        check_iterations(params->iter);
        return;
    }
    if (id != NID_id_scrypt) {
        throw std::runtime_error("不支持的私钥 KDF");
    }
    const auto params = pbe_params(kdf, ASN1_ITEM_rptr(SCRYPT_PARAMS), SCRYPT_PARAMS_free);
    const auto n = positive_integer(params->costParameter);
    const auto r = positive_integer(params->blockSize);
    const auto p = positive_integer(params->parallelizationParameter);
    // The initial PBKDF2 pass processes the salt for each output block.
    // Divide to avoid overflow and let OpenSSL validate memory with a null output.
    if (ASN1_STRING_length(params->salt) > max_scrypt_salt || n > max_scrypt_work / r / p ||
        EVP_PBE_scrypt(nullptr, 0, nullptr, 0, n, r, p, max_scrypt_memory, nullptr, 0) != 1) {
        throw std::runtime_error(kdf_error);
    }
}

// Hash the canonical SubjectPublicKeyInfo, independent of PEM line endings.
std::string spki_fingerprint(EVP_PKEY* key) {
    auto bio = checked(BIO_new(BIO_s_mem()), BIO_free, "无法分配公钥缓冲区");
    if (i2d_PUBKEY_bio(bio.get(), key) != 1) {
        throw std::runtime_error("无法编码公钥");
    }
    const auto der = bio_bytes(bio.get());
    unsigned char digest[32];
    if (EVP_Digest(der.data(), der.size(), digest, nullptr, EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("无法计算 SHA-256 公钥指纹");
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(2 * sizeof(digest));
    for (auto byte : digest) {
        result += hex[byte >> 4];
        result += hex[byte & 15];
    }
    return result;
}

const unsigned char* message(const Bytes& data) {
    static constexpr unsigned char empty = 0;
    return data.empty() ? &empty : data.data();
}

bool verify_signature(EVP_PKEY* key, const Bytes& data, const Bytes& signature) {
    auto ctx = checked(EVP_MD_CTX_new(), EVP_MD_CTX_free, "无法分配验签上下文");
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key) != 1) {
        throw std::runtime_error("无法初始化验签");
    }
    const int result = EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                                        message(data), data.size());
    if (result < 0) {
        throw std::runtime_error("无法执行验签");
    }
    return result == 1;
}

}  // namespace

KeyPair generate_keys(const std::string& password) {
    auto key = checked(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"),
                       EVP_PKEY_free, "无法生成 Ed25519 密钥");
    auto info = checked(EVP_PKEY2PKCS8(key.get()), PKCS8_PRIV_KEY_INFO_free,
                        "无法编码私钥");
    // Keep scrypt within the memory limit of OpenSSL's PKCS#8 reader.
    auto algorithm = checked(
        PKCS5_pbe2_set_scrypt(EVP_aes_256_cbc(), nullptr, 16, nullptr, 1u << 14, 8, 5),
        X509_ALGOR_free, "无法配置私钥加密参数");
    auto encrypted = checked(
        PKCS8_set0_pbe(password.data(), static_cast<int>(password.size()), info.get(), algorithm.get()),
        X509_SIG_free, "无法加密私钥");
    algorithm.release();  // Ownership transfers to encrypted on success.
    auto priv = checked(BIO_new(BIO_s_mem()), BIO_free, "无法分配私钥缓冲区");
    auto pub = checked(BIO_new(BIO_s_mem()), BIO_free, "无法分配公钥缓冲区");
    if (PEM_write_bio_PKCS8(priv.get(), encrypted.get()) != 1 ||
        PEM_write_bio_PUBKEY(pub.get(), key.get()) != 1) {
        throw std::runtime_error("无法导出 PEM 密钥");
    }
    return {bio_bytes(priv.get()), bio_bytes(pub.get())};
}

Bytes sign(const Bytes& data, const Bytes& private_pem, const std::string& password,
           const std::optional<std::string>& expected_fingerprint) {
    auto encrypted = read_pem_key(private_pem, PEM_STRING_PKCS8, d2i_X509_SIG, X509_SIG_free);
    check_private_key_cost(encrypted.get());
    auto info = checked(
        PKCS8_decrypt(encrypted.get(), password.data(), static_cast<int>(password.size())),
        PKCS8_PRIV_KEY_INFO_free, "私钥密码错误或文件损坏");
    auto key = checked(EVP_PKCS82PKEY(info.get()), EVP_PKEY_free, "无法解析私钥");
    if (EVP_PKEY_is_a(key.get(), "ED25519") != 1) {
        throw std::runtime_error("需要 Ed25519 私钥");
    }
    if (expected_fingerprint && spki_fingerprint(key.get()) != *expected_fingerprint) {
        throw SigningKeyMismatch("签名失败，私钥对应的公钥指纹与指定指纹不匹配。");
    }

    auto ctx = checked(EVP_MD_CTX_new(), EVP_MD_CTX_free, "无法分配签名上下文");
    Bytes signature(signature_size);
    std::size_t size = signature.size();
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestSign(ctx.get(), signature.data(), &size, message(data), data.size()) != 1 ||
        size != signature_size) {
        throw std::runtime_error("文件签名失败");
    }
    // Verify with the public component of the signing key before returning the signature.
    if (!verify_signature(key.get(), data, signature)) {
        throw std::runtime_error("签名自检失败，未保存签名");
    }
    return signature;
}

std::string fingerprint(const Bytes& public_pem) {
    return spki_fingerprint(read_public_key(public_pem).get());
}

bool verify(const Bytes& data, const Bytes& public_pem, const Bytes& signature,
            const std::string& expected_fingerprint) {
    if (signature.size() != signature_size) {
        return false;
    }
    auto key = read_public_key(public_pem);
    if (!expected_fingerprint.empty() && spki_fingerprint(key.get()) != expected_fingerprint) {
        return false;
    }
    return verify_signature(key.get(), data, signature);
}

}  // namespace cp
