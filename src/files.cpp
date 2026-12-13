#include "files.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#include <cstdint>
#include <io.h>
#include <memory>
#include <share.h>
#include <string>
#include <sys/stat.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <unistd.h>
#endif

namespace cp {
namespace fs = std::filesystem;

namespace {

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
    constexpr std::size_t chunk_size = 64 * 1024;
    Bytes buffer((std::min)(chunk_size, expected.size()));
    std::size_t offset = 0;
    while (offset < expected.size()) {
        const auto count = (std::min)(buffer.size(), expected.size() - offset);
        if (!in.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(count)) ||
            std::memcmp(buffer.data(), expected.data() + offset, count) != 0) {
            break;
        }
        offset += count;
    }
    if (!buffer.empty()) {
        OPENSSL_cleanse(buffer.data(), buffer.size());
    }
    if (offset != expected.size() || !at_end(in)) {
        throw std::runtime_error("输入文件在处理过程中发生变化或无法完整读取，请重试");
    }
}

namespace {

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

void discard_empty_file(HANDLE file) {
    FILE_DISPOSITION_INFO disposition{TRUE};
    const auto marked = SetFileInformationByHandle(file, FileDispositionInfo,
                                                   &disposition, sizeof(disposition));
    CloseHandle(file);
    if (!marked) {
        throw std::runtime_error("无法删除未写入的空输出文件");
    }
}

int open_owner_file(const fs::path& path, int& fd) {
    const auto descriptor = owner_security_descriptor();
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor.get(), FALSE};
    const auto file = CreateFileW(path.c_str(), GENERIC_WRITE | READ_CONTROL | DELETE, 0, &attributes,
                                  CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                                  nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const auto error = GetLastError();
        return error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS ? EEXIST : EACCES;
    }
    if (!has_owner_access_only(file, descriptor.get())) {
        discard_empty_file(file);
        throw std::runtime_error("无法确认敏感输出仅当前用户可访问，请使用支持 Windows ACL 的位置");
    }
    fd = _open_osfhandle(reinterpret_cast<std::intptr_t>(file), _O_BINARY | _O_NOINHERIT);
    if (fd < 0) {
        const auto error = errno;
        discard_empty_file(file);
        return error;
    }
    return 0;
}
#endif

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
    explicit NewFile(const fs::path& path, [[maybe_unused]] OutputAccess access) : path_(path) {
#ifdef _WIN32
        if (path.relative_path().native().find(L':') != std::wstring::npos) {
            throw std::runtime_error("不支持写入备用数据流");
        }
        const int flags = _O_WRONLY | _O_BINARY | _O_CREAT | _O_EXCL | _O_NOINHERIT;
        const auto error = access == OutputAccess::owner_only
            ? open_owner_file(path, fd_)
            : _wsopen_s(&fd_, path.c_str(), flags, _SH_DENYRW, _S_IREAD | _S_IWRITE);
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

void save_file(const fs::path& path, const Bytes& data, OutputAccess access) {
    NewFile file(path, access);
    file.write_and_close(data);
    file.keep();
}

void save_keys(const fs::path& priv, const fs::path& pub, const KeyPair& keys) {
    NewFile private_file(priv, OutputAccess::owner_only);
    NewFile public_file(pub, OutputAccess::standard);
    private_file.write_and_close(keys.private_pem);
    public_file.write_and_close(keys.public_pem);
    private_file.keep();
    public_file.keep();
}

}  // namespace cp
