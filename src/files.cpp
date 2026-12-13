#include "files.hpp"

#include <openssl/crypto.h>

#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#include <io.h>
#include <share.h>
#include <sys/stat.h>
#else
#include <unistd.h>
#endif

namespace cp {
namespace fs = std::filesystem;

Bytes read_file(const fs::path& path, std::size_t limit) {
    if (!fs::is_regular_file(path)) {
        throw std::runtime_error("找不到输入文件或文件类型不受支持");
    }
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    const std::streamoff length = in.tellg();
    if (!in || length < 0) {
        throw std::runtime_error("无法打开输入文件");
    }
    if (static_cast<std::uintmax_t>(length) > limit) {
        throw std::runtime_error("输入文件超过大小限制");
    }
    Bytes data(static_cast<std::size_t>(length));
    in.seekg(0);
    if (length > 0) {
        in.read(reinterpret_cast<char*>(data.data()), length);
    }
    if (!in || in.peek() != std::ifstream::traits_type::eof() || in.bad()) {
        if (!data.empty()) {
            OPENSSL_cleanse(data.data(), data.size());
        }
        throw std::runtime_error("读取失败或文件大小在读取时发生变化");
    }
    return data;
}

namespace {

int close_file(int fd) {
#ifdef _WIN32
    return _close(fd);
#else
    return ::close(fd);
#endif
}

// Create exclusively, including when the destination is a dangling symlink.
// Keep ownership until all files of an operation have been written and closed.
class NewFile {
public:
    explicit NewFile(const fs::path& path) : path_(path) {
#ifdef _WIN32
        if (path.relative_path().native().find(L':') != std::wstring::npos) {
            throw std::runtime_error("不支持写入备用数据流");
        }
        const int flags = _O_WRONLY | _O_BINARY | _O_CREAT | _O_EXCL | _O_NOINHERIT;
        const auto error = _wsopen_s(&fd_, path.c_str(), flags, _SH_DENYRW,
                                     _S_IREAD | _S_IWRITE);
#else
        fd_ = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        const int error = fd_ < 0 ? errno : 0;
#endif
        if (error == EEXIST) {
            throw std::runtime_error("输出文件已存在，请换一个文件名");
        }
        if (error) {
            throw std::runtime_error("无法创建输出文件，请检查目录和权限");
        }
    }

    NewFile(const NewFile&) = delete;
    NewFile& operator=(const NewFile&) = delete;

    ~NewFile() {
        if (fd_ >= 0) {
            close_file(fd_);
        }
        if (!keep_) {
            std::error_code ignored;
            fs::remove(path_, ignored);
        }
    }

    void write_and_close(const Bytes& data) {
        std::size_t offset = 0;
        while (offset < data.size()) {
            const auto remaining = data.size() - offset;
#ifdef _WIN32
            const auto n = _write(fd_, data.data() + offset, static_cast<unsigned>(remaining));
#else
            const auto n = ::write(fd_, data.data() + offset, remaining);
#endif
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                throw std::runtime_error("写入文件失败");
            }
            offset += static_cast<std::size_t>(n);
        }
        const auto result = close_file(fd_);
        fd_ = -1;
        if (result != 0) {
            throw std::runtime_error("保存文件失败");
        }
    }

    void keep() { keep_ = true; }

private:
    fs::path path_;
    int fd_ = -1;
    bool keep_ = false;
};

}  // namespace

void save_file(const fs::path& path, const Bytes& data) {
    NewFile file(path);
    file.write_and_close(data);
    file.keep();
}

void save_keys(const fs::path& priv, const fs::path& pub, const KeyPair& keys) {
    NewFile private_file(priv);
    NewFile public_file(pub);
    private_file.write_and_close(keys.private_pem);
    public_file.write_and_close(keys.public_pem);
    private_file.keep();
    public_file.keep();
}

}  // namespace cp
