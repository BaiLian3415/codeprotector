#include "protector.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>

#include <climits>
#include <memory>
#include <stdexcept>

namespace cp {
namespace {

constexpr std::size_t signature_size = 64;
constexpr int kdf_iterations = 600'000;

template <typename T, typename D>
auto checked(T* ptr, D deleter, const char* error) {
    if (!ptr) {
        throw std::runtime_error(error);
    }
    return std::unique_ptr<T, D>(ptr, deleter);
}

auto pem_input(const Bytes& pem) {
    if (pem.empty() || pem.size() > INT_MAX) {
        throw std::runtime_error("密钥文件大小无效");
    }
    return checked(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())),
                   BIO_free, "无法读取密钥");
}

Bytes pem_bytes(BIO* bio) {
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

const unsigned char* message(const Bytes& data) {
    static constexpr unsigned char empty = 0;
    return data.empty() ? &empty : data.data();
}

}  // namespace

KeyPair generate_keys(const std::string& password) {
    auto key = checked(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"),
                       EVP_PKEY_free, "无法生成 Ed25519 密钥");
    auto info = checked(EVP_PKEY2PKCS8(key.get()), PKCS8_PRIV_KEY_INFO_free,
                        "无法编码私钥");
    // Choose the PBKDF2 work factor explicitly instead of the PEM writer default.
    auto encrypted = checked(
        PKCS8_encrypt(-1, EVP_aes_256_cbc(), password.data(), static_cast<int>(password.size()),
                      nullptr, 16, kdf_iterations, info.get()),
        X509_SIG_free, "无法加密私钥");
    auto priv = checked(BIO_new(BIO_s_mem()), BIO_free, "无法分配私钥缓冲区");
    auto pub = checked(BIO_new(BIO_s_mem()), BIO_free, "无法分配公钥缓冲区");
    if (PEM_write_bio_PKCS8(priv.get(), encrypted.get()) != 1 ||
        PEM_write_bio_PUBKEY(pub.get(), key.get()) != 1) {
        throw std::runtime_error("无法导出 PEM 密钥");
    }
    return {pem_bytes(priv.get()), pem_bytes(pub.get())};
}

Bytes sign(const Bytes& data, const Bytes& private_pem, const std::string& password) {
    auto bio = pem_input(private_pem);
    auto encrypted = checked(PEM_read_bio_PKCS8(bio.get(), nullptr, no_prompt, nullptr),
                             X509_SIG_free, "需要加密的 PKCS#8 私钥");
    auto info = checked(
        PKCS8_decrypt(encrypted.get(), password.data(), static_cast<int>(password.size())),
        PKCS8_PRIV_KEY_INFO_free, "私钥密码错误或文件损坏");
    auto key = checked(EVP_PKCS82PKEY(info.get()), EVP_PKEY_free, "无法解析私钥");
    if (EVP_PKEY_is_a(key.get(), "ED25519") != 1) {
        throw std::runtime_error("需要 Ed25519 私钥");
    }

    auto ctx = checked(EVP_MD_CTX_new(), EVP_MD_CTX_free, "无法分配签名上下文");
    Bytes signature(signature_size);
    std::size_t size = signature.size();
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestSign(ctx.get(), signature.data(), &size, message(data), data.size()) != 1 ||
        size != signature_size) {
        throw std::runtime_error("文件签名失败");
    }
    return signature;
}

bool verify(const Bytes& data, const Bytes& public_pem, const Bytes& signature) {
    if (signature.size() != signature_size) {
        return false;
    }
    auto bio = pem_input(public_pem);
    auto key = checked(PEM_read_bio_PUBKEY(bio.get(), nullptr, no_prompt, nullptr),
                       EVP_PKEY_free, "无法读取 PEM 公钥");
    if (EVP_PKEY_is_a(key.get(), "ED25519") != 1) {
        throw std::runtime_error("需要 Ed25519 公钥");
    }
    auto ctx = checked(EVP_MD_CTX_new(), EVP_MD_CTX_free, "无法分配验签上下文");
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        throw std::runtime_error("无法初始化验签");
    }
    const int result = EVP_DigestVerify(ctx.get(), signature.data(), signature.size(),
                                        message(data), data.size());
    if (result < 0) {
        throw std::runtime_error("无法执行验签");
    }
    return result == 1;
}

}  // namespace cp
