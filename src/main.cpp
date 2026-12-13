#include "files.hpp"
#include "version.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <iostream>
#include <optional>
#include <stdexcept>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {
namespace fs = std::filesystem;

constexpr std::size_t pem_limit = 64 * 1024;
constexpr std::size_t max_password = 1023;
constexpr auto usage = "CodeProtector " CODEPROTECTOR_VERSION R"(  |  单文件加密和签名

  codeprotector --version
  codeprotector keyfilegen 密钥文件
  codeprotector encrypt 原文件 密文 [--key-file 密钥文件] [--password-stdin]
  codeprotector decrypt 密文 还原文件 [--key-file 密钥文件] [--password-stdin]
  codeprotector keygen 私钥.pem 公钥.pem [--password-stdin]
  codeprotector sign 文件 私钥.pem 签名.sig [--fingerprint 可信公钥指纹] [--password-stdin]
  codeprotector fingerprint 公钥.pem
  codeprotector verify 文件 公钥.pem 签名.sig [--fingerprint 可信公钥指纹]

原文件最大 256 MiB。所有输出都使用新文件名。
使用 --key-file 时仍需密码。密钥文件须单独保管并备份，丢失后无法解密。
交互输入密码时不显示字符。自动化场景可用 --password-stdin 从管道读取一行。
请通过可信渠道获取公钥或 64 位十六进制 SHA-256 公钥指纹。
签名独立保存，不修改原文件。
)";

std::string normalize_fingerprint(const fs::path& arg) {
    if (arg.native().size() != 64) {
        return {};
    }
    std::string result;
    for (auto ch : arg.native()) {
        if (ch >= 'A' && ch <= 'F') {
            result += static_cast<char>(ch - 'A' + 'a');
        } else if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
            result += static_cast<char>(ch);
        } else {
            return {};
        }
    }
    return result;
}

bool is_terminal() {
#ifdef _WIN32
    return _isatty(_fileno(stdin)) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

struct Password {
    std::string value = std::string(max_password + 2, '\0');
    ~Password() { clear(); }

    void clear() noexcept {
        OPENSSL_cleanse(value.data(), value.size());
        value.clear();
    }

    void read(bool from_pipe, bool confirm) {
        std::size_t length = 0;
        if (from_pipe) {
            if (is_terminal()) {
                throw std::runtime_error("--password-stdin 仅用于重定向输入");
            }
#ifdef _WIN32
            // Text mode treats byte 0x1A as EOF. Handle CRLF explicitly below.
            if (_setmode(_fileno(stdin), _O_BINARY) == -1) {
                throw std::runtime_error("无法设置管道输入模式");
            }
#endif
            std::cin.getline(value.data(), static_cast<std::streamsize>(value.size()));
            if (!std::cin) {
                throw std::runtime_error("无法读取密码或密码过长");
            }
            length = static_cast<std::size_t>(std::cin.gcount());
            if (!std::cin.eof()) {
                --length;  // getline counts the newline but does not store it.
            }
            if (length && value[length - 1] == '\r') {
                --length;
            }
        } else {
            if (!is_terminal()) {
                throw std::runtime_error("请在终端输入密码，管道输入需加 --password-stdin");
            }
            const auto* prompt = confirm ? "设置密码（至少 12 字节）> " : "输入密码 > ";
            if (EVP_read_pw_string(value.data(), static_cast<int>(value.size()),
                                   prompt, confirm) != 0) {
                throw std::runtime_error("无法读取密码或两次输入不一致");
            }
            length = std::strlen(value.c_str());
        }
        if (length < 12 || length > max_password ||
            value.find_first_of("\0\r\n", 0, 3) < length) {
            throw std::runtime_error("密码须为 12 到 1023 字节，不能包含 NUL 或换行符");
        }
        OPENSSL_cleanse(value.data() + length, value.size() - length);
        value.resize(length);
    }
};

class CleanseOnExit {
public:
    explicit CleanseOnExit(cp::Bytes* bytes) noexcept : bytes_(bytes) {}
    CleanseOnExit(const CleanseOnExit&) = delete;
    CleanseOnExit& operator=(const CleanseOnExit&) = delete;

    ~CleanseOnExit() {
        if (bytes_ && !bytes_->empty()) {
            OPENSSL_cleanse(bytes_->data(), bytes_->size());
        }
    }

private:
    cp::Bytes* bytes_;
};

int run(std::vector<fs::path> args) {
    if (args.size() == 1 && args[0] == "--version") {
        std::cout << "CodeProtector " CODEPROTECTOR_VERSION "\n";
        return 0;
    }
    if (args.size() == 1 && (args[0] == "--help" || args[0] == "-h")) {
        std::cout << usage;
        return 0;
    }
    const bool from_pipe = !args.empty() && args.back() == "--password-stdin";
    if (from_pipe) {
        args.pop_back();
    }
    std::optional<std::string> expected;
    if (args.size() == 6 && (args[0] == "sign" || args[0] == "verify") &&
        args[4] == "--fingerprint") {
        expected = normalize_fingerprint(args[5]);
        if (expected->empty()) {
            std::cerr << "公钥指纹必须为 64 个十六进制字符。\n";
            return 2;
        }
        args.resize(4);
    }
    const bool file_crypto = !args.empty() && (args[0] == "encrypt" || args[0] == "decrypt");
    std::optional<fs::path> key_path;
    if (file_crypto && args.size() == 5 && args[3] == "--key-file") {
        key_path = args[4];
        args.resize(3);
    }
    // Never turn a misplaced or misspelled option into a filename.
    const auto invalid_path = [](const fs::path& path) {
        const auto& s = path.native();
        return s.empty() || (s.size() >= 2 && s[0] == '-' && s[1] == '-');
    };
    if (args.empty() || (key_path && invalid_path(*key_path)) ||
        std::any_of(args.begin() + 1, args.end(), invalid_path)) {
        std::cerr << usage;
        return 2;
    }
    Password password;
    if (args.size() == 2 && args[0] == "keyfilegen" && !from_pipe) {
        cp::Bytes key;
        const CleanseOnExit clear_key(&key);
        cp::generate_key_file(key);
        cp::save_file(args[1], key, cp::OutputAccess::owner_only);
        std::cout << "已生成 32 字节随机密钥文件，请单独保管并备份。\n";
    } else if (args.size() == 3 && file_crypto) {
        const bool encrypting = args[0] == "encrypt";
        const auto limit = cp::max_file_size + (encrypting ? 0 : cp::envelope_size);
        cp::Bytes result;
        const CleanseOnExit clear_result(encrypting ? nullptr : &result);
        {
            cp::Bytes key;
            const CleanseOnExit clear_key(&key);
            if (key_path) {
                key = cp::read_file(*key_path, cp::key_file_size);
                if (key.size() != cp::key_file_size) {
                    throw std::runtime_error("密钥文件必须为 32 字节");
                }
                if (fs::equivalent(*key_path, args[1])) {
                    throw std::runtime_error("密钥文件与输入文件必须分开");
                }
            }
            password.read(from_pipe, encrypting);
            auto input = cp::read_file(args[1], limit);
            const CleanseOnExit clear_input(encrypting ? &input : nullptr);
            const auto* extra_key = key_path ? &key : nullptr;
            result = encrypting ? cp::encrypt(input, password.value, extra_key)
                                : cp::decrypt(input, password.value, extra_key);
            password.clear();
            cp::require_unchanged(args[1], input);
            if (key_path) {
                cp::require_unchanged(*key_path, key);
            }
        }
        cp::save_file(args[2], result, encrypting ? cp::OutputAccess::standard
                                                 : cp::OutputAccess::owner_only);
        std::cout << (encrypting ? "加密完成，原文件仍保留。\n" : "解密完成，完整性校验通过。\n");
    } else if (args.size() == 3 && args[0] == "keygen") {
        password.read(from_pipe, true);
        const auto keys = cp::generate_keys(password.value);
        password.clear();
        cp::save_keys(args[1], args[2], keys);
        std::cout << "已生成 Ed25519 密钥对。请保密保存私钥和密码。\n";
    } else if (args.size() == 4 && args[0] == "sign") {
        const auto key = cp::read_file(args[2], pem_limit);
        password.read(from_pipe, false);
        const auto input = cp::read_file(args[1]);
        const auto signature = cp::sign(input, key, password.value, expected);
        password.clear();
        cp::require_unchanged(args[2], key);
        cp::require_unchanged(args[1], input);
        cp::save_file(args[3], signature);
        std::cout << (expected ? "公钥指纹匹配，已生成独立签名。\n"
                              : "已生成独立签名，原文件未修改。\n");
    } else if (args.size() == 2 && args[0] == "fingerprint" && !from_pipe) {
        const auto key = cp::read_file(args[1], pem_limit);
        const auto pin = cp::fingerprint(key);
        cp::require_unchanged(args[1], key);
        std::cout << pin << '\n';
    } else if (args.size() == 4 && args[0] == "verify" && !from_pipe) {
        const auto input = cp::read_file(args[1]);
        const auto key = cp::read_file(args[2], pem_limit);
        const auto signature = fs::file_size(args[3]) == 64 ? cp::read_file(args[3], 64) : cp::Bytes{};
        if (!cp::verify(input, key, signature, expected.value_or(""))) {
            std::cerr << (expected ? "验签失败，公钥指纹或文件签名不匹配。\n"
                                  : "验签失败，文件、签名和公钥不匹配。\n");
            return 1;
        }
        cp::require_unchanged(args[2], key);
        cp::require_unchanged(args[3], signature);
        cp::require_unchanged(args[1], input);
        std::cout << (expected ? "验签通过，公钥指纹和文件签名均匹配。\n"
                              : "验签通过，文件内容与该公钥对应的签名一致。\n");
    } else {
        std::cerr << usage;
        return 2;
    }
    return 0;
}

#ifdef _WIN32
struct ConsoleEncoding {
    UINT input = GetConsoleCP();
    UINT output = GetConsoleOutputCP();
    ConsoleEncoding() {
        if (input) SetConsoleCP(CP_UTF8);
        if (output) SetConsoleOutputCP(CP_UTF8);
    }
    ~ConsoleEncoding() {
        if (input) SetConsoleCP(input);
        if (output) SetConsoleOutputCP(output);
    }
};
#endif
}  // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
    ConsoleEncoding utf8;
#else
int main(int argc, char** argv) {
#endif
    try {
        return run(std::vector<fs::path>(argv + 1, argv + argc));
    } catch (const cp::SigningKeyMismatch& error) {
        std::cerr << error.what() << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "错误：" << error.what() << '\n';
        return 3;
    }
}
