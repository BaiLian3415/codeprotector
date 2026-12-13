#include "files.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <random>
#include <stdexcept>

#ifdef _WIN32
#include <cstdint>
#include <io.h>
#include <new>
#include <windows.h>
#else
#include <cstdio>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace cp {
namespace fs = std::filesystem;

std::string read_source(const fs::path& path) {
    // libclang keeps both tokens and an AST, so bound the main source before parsing it.
    constexpr std::size_t limit = 8u * 1024 * 1024;
    if (!fs::is_regular_file(path)) {
        throw std::runtime_error("请输入一个存在的 C++ 源文件");
    }
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    const std::streamoff length = in.tellg();
    if (!in || length < 0) {
        throw std::runtime_error("无法打开输入文件");
    }
    if (length > static_cast<std::streamoff>(limit)) {
        throw std::runtime_error("源文件超过 8 MiB");
    }
    std::string data(static_cast<std::size_t>(length), '\0');
    if (!in.seekg(0) || !in.read(data.data(), length) ||
        in.peek() != std::ifstream::traits_type::eof() || in.bad()) {
        throw std::runtime_error("读取失败或源文件在读取时发生变化");
    }
    if (data.empty() || data.find('\0') != std::string::npos) {
        throw std::runtime_error("请输入非空的 UTF-8 C++ 源文件");
    }
    return data;
}

void require_unchanged(const fs::path& path, const std::string& expected) {
    if (read_source(path) != expected) {
        throw std::runtime_error("源文件在混淆过程中发生变化，请重试");
    }
}

namespace {

constexpr auto collision = "输出文件已存在，请换一个文件名";
constexpr auto create_error = "无法在目标目录创建临时文件，请检查目录和权限";
constexpr auto publish_error = "无法安全保存输出文件，请检查目标目录和文件系统";

fs::path temporary_name() {
    std::random_device random;
    constexpr char hex[] = "0123456789abcdef";
    std::string name = ".codeprotector-";
    for (unsigned i = 0; i < 32; ++i) {
        name += hex[random() & 15u];
    }
    return name + ".tmp";
}

#ifdef _WIN32
bool delete_on_close(HANDLE file, bool remove) {
    FILE_DISPOSITION_INFO disposition{static_cast<BOOLEAN>(remove)};
    return SetFileInformationByHandle(file, FileDispositionInfo,
                                      &disposition, sizeof(disposition)) != 0;
}

int open_stage(const fs::path& destination) {
    if (destination.relative_path().native().find(L':') != std::wstring::npos) {
        throw std::runtime_error("不支持写入备用数据流");
    }
    const auto path = destination.parent_path() / temporary_name();
    const auto file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
                                  0, nullptr, CREATE_NEW,
                                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw std::runtime_error(create_error);
    }
    // Keep exclusive access and arrange for cleanup even if the process stops mid-write.
    if (!delete_on_close(file, true)) {
        CloseHandle(file);
        throw std::runtime_error("无法设置临时文件自动清理");
    }
    const auto fd = _open_osfhandle(reinterpret_cast<std::intptr_t>(file),
                                   _O_RDWR | _O_BINARY | _O_NOINHERIT);
    if (fd < 0) {
        CloseHandle(file);
        throw std::runtime_error(create_error);
    }
    return fd;
}
#endif

// Compare the staged file with the validated source before publishing it.
void write_and_check(int fd, const std::string& data) {
    for (std::size_t offset = 0; offset < data.size();) {
        const auto remaining = data.size() - offset;
#ifdef _WIN32
        const auto n = _write(fd, data.data() + offset, static_cast<unsigned>(remaining));
#else
        const auto n = ::write(fd, data.data() + offset, remaining);
#endif
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            throw std::runtime_error("写入文件失败");
        }
        offset += static_cast<std::size_t>(n);
    }
#ifdef _WIN32
    if (_commit(fd) != 0 || _lseeki64(fd, 0, SEEK_SET) != 0) {
#else
    if (::fsync(fd) != 0 || ::lseek(fd, 0, SEEK_SET) != 0) {
#endif
        throw std::runtime_error("无法同步或定位输出文件");
    }

    constexpr std::size_t chunk_size = 64 * 1024;
    char buffer[chunk_size];
    std::size_t offset = 0;
    for (;;) {
#ifdef _WIN32
        const auto n = _read(fd, buffer, static_cast<unsigned>(chunk_size));
#else
        const auto n = ::read(fd, buffer, chunk_size);
#endif
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0 && offset == data.size()) {
            return;
        }
        if (n <= 0 || static_cast<std::size_t>(n) > data.size() - offset ||
            std::memcmp(buffer, data.data() + offset, static_cast<std::size_t>(n)) != 0) {
            throw std::runtime_error("输出文件回读校验失败");
        }
        offset += static_cast<std::size_t>(n);
    }
}

// Publish without replacing an existing name, even a dangling symlink.
class StagedFile {
public:
    StagedFile() = default;
    StagedFile(const StagedFile&) = delete;
    StagedFile& operator=(const StagedFile&) = delete;

    void prepare(const fs::path& path, const std::string& data) {
        if (!path.has_filename() || path.filename() == "." || path.filename() == "..") {
            throw std::runtime_error("输出文件名无效");
        }
#ifdef _WIN32
        destination_ = fs::absolute(path);
        fd_ = open_stage(destination_);
#else
        destination_ = path.filename();
        const auto parent = path.has_parent_path() ? path.parent_path() : fs::path(".");
#ifdef O_PATH
        constexpr int directory_flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
#else
        constexpr int directory_flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
#endif
        directory_ = ::open(parent.c_str(), directory_flags);
        if (directory_ < 0) {
            throw std::runtime_error(create_error);
        }
#if defined(__linux__) && defined(O_TMPFILE) && defined(AT_EMPTY_PATH)
        // O_EXCL would prohibit subsequently linking this unnamed inode.
        if (::access("/proc/self/fd", X_OK) == 0) {
            fd_ = ::openat(directory_, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
        }
#endif
        if (fd_ < 0) {
            temporary_ = temporary_name();
            fd_ = ::openat(directory_, temporary_.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
        }
        if (fd_ < 0) {
            throw std::runtime_error(create_error);
        }
#endif
        write_and_check(fd_, data);
    }

    void publish() {
#ifdef _WIN32
        const auto name_bytes = destination_.native().size() * sizeof(wchar_t);
        std::string storage(sizeof(FILE_RENAME_INFO) + name_bytes, '\0');
        auto* info = new (storage.data()) FILE_RENAME_INFO{};
        info->ReplaceIfExists = FALSE;
        info->FileNameLength = static_cast<DWORD>(name_bytes);
        std::memcpy(info->FileName, destination_.c_str(), name_bytes);
        const auto handle = reinterpret_cast<HANDLE>(_get_osfhandle(fd_));
        if (!delete_on_close(handle, false) ||
            !SetFileInformationByHandle(handle, FileRenameInfo, info,
                                        static_cast<DWORD>(storage.size()))) {
            const auto error = GetLastError();
            throw std::runtime_error(error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS
                                         ? collision : publish_error);
        }
#else
#if defined(__linux__) && defined(O_TMPFILE) && defined(AT_EMPTY_PATH)
        if (temporary_.empty()) {
            const auto* target = destination_.c_str();
            // An unprivileged process may need the /proc fallback for AT_EMPTY_PATH.
            if (::linkat(fd_, "", directory_, target, AT_EMPTY_PATH) != 0) {
                if (errno == EEXIST) {
                    throw std::runtime_error(collision);
                }
                const auto source = "/proc/self/fd/" + std::to_string(fd_);
                if (::linkat(AT_FDCWD, source.c_str(), directory_, target, AT_SYMLINK_FOLLOW) != 0) {
                    throw std::runtime_error(errno == EEXIST ? collision : publish_error);
                }
            }
        } else
#endif
        {
            if (!owns(temporary_)) {
                throw std::runtime_error(publish_error);
            }
            publish_named();
        }
        published_ = true;
        if (!owns(destination_)) {
            throw std::runtime_error(publish_error);
        }
#endif
    }

    void keep() noexcept { keep_ = true; }

    ~StagedFile() {
#ifdef _WIN32
        if (fd_ >= 0) {
            if (!keep_) {
                delete_on_close(reinterpret_cast<HANDLE>(_get_osfhandle(fd_)), true);
            }
            _close(fd_);
        }
#else
        if (fd_ >= 0) {
            if (!keep_ && published_ && owns(destination_)) {
                ::unlinkat(directory_, destination_.c_str(), 0);
            }
            if (!temporary_.empty() && owns(temporary_)) {
                ::unlinkat(directory_, temporary_.c_str(), 0);
            }
            ::close(fd_);
        }
        if (directory_ >= 0) {
            ::close(directory_);
        }
#endif
    }

private:
    fs::path destination_;
    int fd_ = -1;
    bool keep_ = false;
#ifndef _WIN32
    int directory_ = -1;
    fs::path temporary_;
    bool published_ = false;

    void publish_named() {
        const auto* source = temporary_.c_str();
        const auto* target = destination_.c_str();
#if defined(__linux__) && defined(RENAME_NOREPLACE)
        if (::renameat2(directory_, source, directory_, target, RENAME_NOREPLACE) == 0) {
            temporary_.clear();
            return;
        }
        if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) {
            throw std::runtime_error(errno == EEXIST ? collision : publish_error);
        }
#endif
        if (::linkat(directory_, source, directory_, target, 0) != 0) {
            throw std::runtime_error(errno == EEXIST ? collision : publish_error);
        }
    }

    bool owns(const fs::path& name) const noexcept {
        struct stat file{}, entry{};
        return ::fstat(fd_, &file) == 0 &&
               ::fstatat(directory_, name.c_str(), &entry, AT_SYMLINK_NOFOLLOW) == 0 &&
               file.st_dev == entry.st_dev && file.st_ino == entry.st_ino;
    }
#endif
};

}  // namespace

void save_source(const fs::path& path, const std::string& source) {
    StagedFile file;
    file.prepare(path, source);
    file.publish();
    file.keep();
}

}  // namespace cp
