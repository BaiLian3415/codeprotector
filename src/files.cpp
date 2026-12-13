#include "files.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>

#ifdef _WIN32
#include <cstdint>
#include <io.h>
#include <memory>
#include <new>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <cstdio>
#include <unistd.h>
#endif

namespace cp {
namespace fs = std::filesystem;

namespace {

constexpr std::size_t chunk_size = 64 * 1024;

struct ReadBuffer {
    unsigned char bytes[chunk_size];
    ~ReadBuffer() { OPENSSL_cleanse(bytes, sizeof(bytes)); }
};

std::ifstream open_input(const fs::path& path) {
    if (!fs::is_regular_file(path)) {
        throw std::runtime_error("找不到输入文件或文件类型不受支持");
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("无法打开输入文件");
    }
    return in;
}

bool at_end(std::ifstream& in) {
    return in && in.peek() == std::ifstream::traits_type::eof() && !in.bad();
}

}  // namespace

Bytes read_file(const fs::path& path, std::size_t limit) {
    auto in = open_input(path);
    in.seekg(0, std::ios::end);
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
    if (!at_end(in)) {
        if (!data.empty()) {
            OPENSSL_cleanse(data.data(), data.size());
        }
        throw std::runtime_error("读取失败或文件大小在读取时发生变化");
    }
    return data;
}

// Reopen the path to catch replacements as well as same-size edits.
void require_unchanged(const fs::path& path, const Bytes& expected) {
    auto in = open_input(path);
    ReadBuffer buffer;
    std::size_t offset = 0;
    while (offset < expected.size()) {
        const auto count = (std::min)(chunk_size, expected.size() - offset);
        if (!in.read(reinterpret_cast<char*>(buffer.bytes), static_cast<std::streamsize>(count)) ||
            CRYPTO_memcmp(buffer.bytes, expected.data() + offset, count) != 0) {
            break;
        }
        offset += count;
    }
    if (offset != expected.size() || !at_end(in)) {
        throw std::runtime_error("输入文件在处理过程中发生变化或无法完整读取，请重试");
    }
}

namespace {

constexpr auto collision = "输出文件已存在，请换一个文件名";
constexpr auto create_error = "无法在目标目录创建临时文件，请检查目录和权限";
constexpr auto publish_error = "无法安全保存输出文件，请检查目标目录和文件系统";

fs::path temporary_name() {
    unsigned char random[16];
    if (RAND_bytes(random, sizeof(random)) != 1) {
        throw std::runtime_error("无法生成临时文件名");
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string name = ".codeprotector-";
    for (auto byte : random) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }
    return name + ".tmp";
}

#ifdef _WIN32
auto owner_security_descriptor() {
    constexpr auto error = "无法设置仅当前用户可访问的输出权限";
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) {
        throw std::runtime_error(error);
    }
    const std::unique_ptr<void, decltype(&CloseHandle)> token(raw_token, CloseHandle);
    struct {
        TOKEN_USER user;
        BYTE sid[SECURITY_MAX_SID_SIZE];
    } identity{};
    DWORD length = 0;
    LPWSTR raw_sid = nullptr;
    if (!GetTokenInformation(token.get(), TokenUser, &identity, sizeof(identity), &length) ||
        !ConvertSidToStringSidW(identity.user.User.Sid, &raw_sid)) {
        throw std::runtime_error(error);
    }
    const std::unique_ptr<wchar_t, decltype(&LocalFree)> sid(raw_sid, LocalFree);
    const std::wstring user_sid(sid.get());
    // Set the owner explicitly and protect the DACL from directory inheritance.
    const auto sddl = L"O:" + user_sid + L"D:P(A;;FA;;;" + user_sid + L")";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) {
        throw std::runtime_error(error);
    }
    return std::unique_ptr<void, decltype(&LocalFree)>(descriptor, LocalFree);
}

bool has_owner_access_only(HANDLE file, PSECURITY_DESCRIPTOR expected) {
    PSID expected_owner = nullptr;
    BOOL defaulted = FALSE;
    if (!GetSecurityDescriptorOwner(expected, &expected_owner, &defaulted)) {
        return false;
    }

    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR raw_descriptor = nullptr;
    const auto error = GetSecurityInfo(file, SE_FILE_OBJECT,
                                       OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                       &owner, nullptr, &acl, nullptr, &raw_descriptor);
    const std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw_descriptor, LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0;
    void* entry = nullptr;
    if (error != ERROR_SUCCESS || !owner || !EqualSid(owner, expected_owner) ||
        !GetSecurityDescriptorControl(descriptor.get(), &control, &revision) ||
        !(control & SE_DACL_PROTECTED) || !acl || acl->AceCount != 1 || !GetAce(acl, 0, &entry)) {
        return false;
    }
    auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(entry);
    return ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Header.AceFlags == 0 &&
           ace->Mask == FILE_ALL_ACCESS && EqualSid(&ace->SidStart, expected_owner);
}

bool delete_on_close(HANDLE file, bool remove) {
    FILE_DISPOSITION_INFO disposition{static_cast<BOOLEAN>(remove)};
    return SetFileInformationByHandle(file, FileDispositionInfo,
                                      &disposition, sizeof(disposition)) != 0;
}

int open_stage(const fs::path& destination, OutputAccess access) {
    if (destination.relative_path().native().find(L':') != std::wstring::npos) {
        throw std::runtime_error("不支持写入备用数据流");
    }
    const auto path = destination.parent_path() / temporary_name();
    std::unique_ptr<void, decltype(&LocalFree)> descriptor(nullptr, LocalFree);
    if (access == OutputAccess::owner_only) {
        descriptor = owner_security_descriptor();
    }
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor.get(), FALSE};
    const auto file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
                                  0, &attributes, CREATE_NEW,
                                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw std::runtime_error(create_error);
    }
    // Keep exclusive access and arrange for cleanup even if the process stops mid-write.
    if (!delete_on_close(file, true)) {
        CloseHandle(file);
        throw std::runtime_error("无法设置临时文件自动清理");
    }
    if (descriptor && !has_owner_access_only(file, descriptor.get())) {
        CloseHandle(file);
        throw std::runtime_error("无法确认敏感输出仅当前用户可访问，请使用支持 Windows ACL 的位置");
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

// Verify the bytes behind the same open descriptor. Never reopen a temporary
// pathname to decide whether sensitive output can be published.
void write_and_check(int fd, const Bytes& data) {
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

    ReadBuffer buffer;
    std::size_t offset = 0;
    for (;;) {
#ifdef _WIN32
        const auto n = _read(fd, buffer.bytes, static_cast<unsigned>(chunk_size));
#else
        const auto n = ::read(fd, buffer.bytes, chunk_size);
#endif
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0 && offset == data.size()) {
            return;
        }
        if (n <= 0 || static_cast<std::size_t>(n) > data.size() - offset ||
            CRYPTO_memcmp(buffer.bytes, data.data() + offset, static_cast<std::size_t>(n)) != 0) {
            throw std::runtime_error("输出文件回读校验失败");
        }
        offset += static_cast<std::size_t>(n);
    }
}

// Both the staged file and any uncommitted key-pair output remain ours until
// keep(). Publishing never replaces an existing name, even a dangling symlink.
class StagedFile {
public:
    StagedFile() = default;
    StagedFile(const StagedFile&) = delete;
    StagedFile& operator=(const StagedFile&) = delete;

    void prepare(const fs::path& path, const Bytes& data, OutputAccess access) {
        if (!path.has_filename() || path.filename() == "." || path.filename() == "..") {
            throw std::runtime_error("输出文件名无效");
        }
#ifdef _WIN32
        destination_ = fs::absolute(path);
        fd_ = open_stage(destination_, access);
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
        if (access == OutputAccess::owner_only) {
            struct stat status{};
            if (::fstat(fd_, &status) != 0 || !S_ISREG(status.st_mode) ||
                status.st_uid != ::geteuid() || !(status.st_mode & S_IRUSR) ||
                (status.st_mode & (S_IRWXG | S_IRWXO))) {
                throw std::runtime_error("无法确认敏感输出仅当前用户可读，请检查权限和文件系统");
            }
        }
#endif
        write_and_check(fd_, data);
    }

    void publish() {
#ifdef _WIN32
        const auto name_bytes = destination_.native().size() * sizeof(wchar_t);
        Bytes storage(sizeof(FILE_RENAME_INFO) + name_bytes);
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

void save_file(const fs::path& path, const Bytes& data, OutputAccess access) {
    StagedFile file;
    file.prepare(path, data, access);
    file.publish();
    file.keep();
}

void save_keys(const fs::path& priv, const fs::path& pub, const KeyPair& keys) {
    StagedFile private_file, public_file;
    private_file.prepare(priv, keys.private_pem, OutputAccess::owner_only);
    public_file.prepare(pub, keys.public_pem, OutputAccess::standard);
    public_file.publish();
    private_file.publish();
    public_file.keep();
    private_file.keep();
}

}  // namespace cp
