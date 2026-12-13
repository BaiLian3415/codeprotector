# CodeProtector

用密码加密单个源码文件，可额外指定随机密钥文件。也可以为源码、EXE、DLL 生成可独立验证的 Ed25519 签名。工具在本地运行，保留原文件，遇到同名输出会停止。单个原文件上限为 **256 MiB**。

## Windows 快速上手

在 [GitHub Actions](https://github.com/BaiLian3415/codeprotector/actions) 中打开对应提交的成功构建，在页面底部下载 `CodeProtector-版本号-windows-x64` 并解压。在解压目录打开 PowerShell，运行 `.\codeprotector.exe --version` 查看版本，运行 `.\codeprotector.exe --help` 查看命令。也可以按下方步骤自行编译。

### 加密和还原源码

假设当前目录有 `main.cpp`，依次执行以下命令。

```powershell
.\codeprotector.exe encrypt main.cpp main.cpp.cprotect
.\codeprotector.exe decrypt main.cpp.cprotect main.restored.cpp
```

加密时输入并确认新密码，解密时输入同一个密码。终端不显示密码字符。密码错误或密文校验不通过时，工具不会创建还原文件。可以用 `Get-FileHash main.cpp,main.restored.cpp` 比对两份文件。

**加密后原来的明文仍在磁盘上。** 分享或备份时只选需要的文件。请用密码管理器保存足够长的随机密码，丢失密码后本工具无法恢复明文。

### 额外使用随机密钥文件

从 1.0.12 开始，给 `encrypt` 加上 `--key-file` 即可生成 v3 密文。即使密码泄露，解密仍需要原密钥文件。先在可信位置生成一次密钥文件并单独备份。下面的示例将密钥文件放在用户主目录，实际使用时可换成单独保管的移动存储设备。

```powershell
$key = "$HOME\source-backup.key"
.\codeprotector.exe keyfilegen "$key"
.\codeprotector.exe encrypt main.cpp main.v3.cprotect --key-file "$key"
.\codeprotector.exe decrypt main.v3.cprotect main.checked.cpp --key-file "$key"
Get-FileHash main.cpp,main.checked.cpp
```

**密码或密钥文件任一丢失，都会导致 v3 密文无法恢复。** `keyfilegen` 每次生成新的 32 字节随机数据，重新生成同名文件无法恢复原密钥。请勿用文本编辑器保存密钥文件、把它提交到仓库或与密文一起分发。备份后，用备份的密钥文件试解密，并确认两份文件的哈希值一致。密钥文件可以复用，每次加密都会生成新盐和 nonce。

原来的纯密码命令仍生成 v2 密文。解密 v1、v2 时请省略 `--key-file`，解密 v3 时必须提供。模式不匹配会报错退出。要迁移旧密文，请在可信目录解密后用新文件名重新加密，并在验证成功前保留旧密文。

### 给源码、EXE 或 DLL 签名

先在自己控制的目录生成一次密钥对。私钥使用单独的密码加密，请保存在仓库之外。示例把密钥放在当前用户的主目录。

```powershell
.\codeprotector.exe keygen "$HOME\signing-private.pem" "$HOME\signing-public.pem"
.\codeprotector.exe sign app.exe "$HOME\signing-private.pem" app.exe.sig
.\codeprotector.exe verify app.exe "$HOME\signing-public.pem" app.exe.sig
```

把 `app.exe` 换成 `plugin.dll` 或 `main.cpp` 即可对其他文件使用同一流程。每个版本使用新的签名文件名。

从 1.0.11 开始，`sign` 在保存签名前会用私钥对应的公钥，在内存中验证新签名是否与原文匹配。自检失败时，程序返回退出码 3，不创建签名文件。要确认使用的是预期的发布密钥，请通过 `--fingerprint` 指定已核实的公钥指纹。

从 1.0.6 开始，`sign`、`fingerprint` 和 `verify` 要求每份密钥文件只含一个对应类型的 PEM 块。请将多把密钥分别保存，移除块外的说明文字。块外允许空格、制表符和换行。

- 发布者分发文件和对应的 `.sig`，私钥及其密码只留在签名端。
- 接收者从独立的可信渠道获取公钥或其 SHA-256 指纹。未指定指纹时，验签只检查文件和签名是否与所给公钥匹配。
- 签名覆盖文件的全部字节。换行转换、重新编译、添加 Windows 证书签名都会改变文件内容，请在最终发布文件上签名。文件名、路径和权限不参与签名。
- 验签通过表示文件与所用公钥和签名相符。工具不会运行待检文件，也不判断文件是否安全。此处使用独立签名，Windows 属性页不会因此添加 [Authenticode 发布者证书](https://learn.microsoft.com/windows-hardware/drivers/install/authenticode)。

### 核对发布者的公钥指纹

从 1.0.1 开始，发布者可以在自己的可信设备上生成公钥指纹，并通过独立的可信渠道告知接收者。

```powershell
.\codeprotector.exe fingerprint "$HOME\signing-public.pem"
```

从 1.0.8 开始，发布者也可以在签名时提供预先保存的可信公钥指纹。程序会从解密后的私钥计算对应的公钥指纹。若指纹不匹配，`sign` 返回退出码 1，且不会生成签名文件。脚本调用时将 `--password-stdin` 放在指纹之后。

```powershell
$pin = Read-Host "粘贴预先保存的发布公钥指纹"
.\codeprotector.exe sign app.exe "$HOME\signing-private.pem" app.pinned.sig --fingerprint "$pin"
```

接收者先取得并保存该指纹。每次下载新版文件、签名和公钥后，用已保存的指纹验签。

```powershell
$pin = Read-Host "粘贴已通过可信渠道确认的公钥指纹"
.\codeprotector.exe verify app.exe signing-public.pem app.exe.sig --fingerprint "$pin"
```

指纹是对公钥的 DER SubjectPublicKeyInfo 计算的 SHA-256，显示为 64 个十六进制字符，输入时不区分大小写。它不受 PEM 换行差异影响。请勿直接用待验证的下载包内的公钥生成预期指纹，否则公钥、文件与签名一起被替换时仍可能通过验签。发布者更换密钥后需重新确认指纹。

## 构建和测试

需要 C++17 编译器、支持 scrypt 的 OpenSSL 3 开发文件和 CMake 3.20 以上版本。集成测试使用 Python 3.8 以上版本的标准库。仅构建程序可在配置时加 `-DBUILD_TESTING=OFF`。

### Windows x64

安装 Visual Studio 2022 或更新版的「使用 C++ 的桌面开发」、CMake 和 [vcpkg](https://github.com/microsoft/vcpkg)。将 `vcpkg.exe` 所在目录加入 PATH，在项目根目录执行以下命令。

```powershell
$root = Split-Path (Get-Command vcpkg.exe).Source
vcpkg install openssl:x64-windows-static
cmake -S . -B build -A x64 "-DCMAKE_TOOLCHAIN_FILE=$root/scripts/buildsystems/vcpkg.cmake" -DVCPKG_TARGET_TRIPLET=x64-windows-static
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
.\build\Release\codeprotector.exe --help
```

### Linux

在 Debian 或 Ubuntu 上可安装 `g++ cmake libssl-dev python3`，再执行以下命令。

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
./build/codeprotector --help
```

也可以直接编译并运行集成测试。

```sh
mkdir -p build
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic src/*.cpp -lcrypto -o build/codeprotector
python3 tests/test_cli.py ./build/codeprotector -v
```

## 脚本调用

`encrypt`、`decrypt`、`keygen` 和 `sign` 支持在命令末尾加 `--password-stdin`，从重定向的标准输入读取一行密码，不做二次确认。请使用可信的秘密管理工具通过管道传入，避免将密码写进命令行参数、脚本或日志。密码长度为 12 到 1023 **字节**，不能含 NUL、回车或换行。使用非 ASCII 字符时请保持输入编码一致。

同时使用两个选项时，顺序为 `--key-file 路径 --password-stdin`。`keyfilegen` 不需要密码。以 `--` 开头的文件名请写成 `./--文件名` 或使用绝对路径。

| 退出码 | 含义 |
| --- | --- |
| 0 | 操作成功，或签名验证通过 |
| 1 | 文件签名或指定的公钥指纹不匹配 |
| 2 | 命令格式错误或指纹格式无效 |
| 3 | 其他错误，如密码错误、密钥格式无效、文件过大或目标已存在 |

### 输入复查与写出校验

`sign` 在保存签名前复查原文件和私钥，`verify` 在报告验签成功前复查原文件、公钥和签名，`fingerprint` 在显示指纹前复查公钥。`encrypt` 和 `decrypt` 在写出前复查输入文件和所用的密钥文件。

复查时，程序用最多 64 KiB 的缓冲区重新读取每个输入，分块比对全部内容。如果内容发生变化或读取失败，程序返回退出码 3，不创建输出文件。

复查只覆盖各输入被比对时的内容。自动发布时仅在 `verify` 返回 0 后继续，并确保被验证的文件在使用前不会被替换。

从 1.0.12 开始，加密完成后，程序用独立的 AES-GCM 上下文在内存中分块解密，核对文件头、认证标签和每一块明文。自检复用派生好的密钥，只需执行一次 scrypt。自检失败不会写出密文。

所有文件输出都会先暂存在目标目录，同步数据后从同一个打开的文件回读并逐字节比对，确认长度和内容一致后才使用最终文件名。目标已存在、写入中断或校验失败时，不会用半成品覆盖目标。额外的验算和回读会增加处理时间。

请在自己控制的目录中操作。Linux 优先使用匿名临时文件，具名暂存时需要文件系统支持无覆盖重命名或硬链接。Windows 需要允许在目标目录创建、读取、重命名和删除临时文件。进程被强制结束时，具名暂存文件可能残留，请按原文件的保密等级处理。`keygen` 会先校验两份文件，再依次保存公钥和私钥，私钥保存失败时尝试撤回本次公钥。两份文件无法跨路径同时提交，断电或存储设备故障仍可能造成数据丢失。

## 格式与限制

| 数据 | 格式 |
| --- | --- |
| 密文 | 8 字节标识（ASCII `CPROTEC` 和版本字节 `01`、`02` 或 `03`）、16 字节随机盐、12 字节随机 nonce、等长密文、16 字节 GCM 标签 |
| v3 文件密钥 | 按 v2 参数计算 scrypt，拼接 32 字节密钥文件原始内容，再用 HKDF-SHA256 提取并扩展到 32 字节。HKDF 使用文件头中的 16 字节盐，info 为 ASCII `CodeProtector v3 AES-256-GCM`，不含末尾空字符 |
| v2 文件密钥 | scrypt，`N = 2^17`、`r = 8`、`p = 1`，输出 32 字节，派生时约需 128 MiB 内存 |
| v1 文件密钥 | PBKDF2-HMAC-SHA256，600,000 次迭代，输出 32 字节 |
| 加密 | AES-256-GCM，前 36 字节作为附加认证数据。通过认证后才创建输出文件 |
| 签名密钥 | Ed25519，加密 PKCS#8 PEM 私钥和 SPKI PEM 公钥。每份 PEM 文件上限为 64 KiB |
| 签名 | 64 字节原始 Ed25519 签名，兼容 OpenSSL 3 |

1.0.12 支持解密 v1、v2、v3。打开 v2 文件至少需要 1.0.2，打开 v3 文件至少需要 1.0.12。

从 1.0.3 开始，新生成的私钥使用 PKCS#8 PBES2，以 scrypt 派生 AES-256-CBC 密钥，参数为 `N = 2^14`、`r = 8`、`p = 5`，使用 16 字节随机盐。已有的 PBKDF2 私钥可继续用于签名。

从 1.0.7 开始，`sign` 在解密私钥前检查密钥派生参数。PBKDF2 和旧式 PBE 的迭代次数上限为 5,000,000。scrypt 要求 `N × r × p ≤ 2^22`，派生内存上限为 32 MiB，盐长度上限为 1,024 字节。外部私钥超出这些限制时，程序返回退出码 3，提示 KDF 参数错误。

工具在内存中处理整个文件。应用持有的加解密明文、密码和密钥文件缓冲区会在使用后清零。请避免处理中修改文件。解密后的文件需按原项目要求设置权限。工具不会隐藏文件大小，也不提供运行时防反编译功能。

Linux 以 `0600` 权限创建文件。写入解密明文、随机密钥文件和签名私钥前，程序会确认当前用户拥有文件且可读，组和其他用户没有权限。Windows 对这三类输出仅向当前用户授予访问权限，要求目标磁盘支持 Windows ACL，例如 NTFS。密文、公钥和签名沿用所在目录的访问控制。

使用 OpenSSL 3 复核签名时可以执行以下命令。

```sh
openssl pkeyutl -verify -pubin -inkey signing-public.pem -rawin -in app.exe -sigfile app.exe.sig
```

## 版本更新

每次交付新版本运行一次 `python tools/bump_patch.py`，只递增补丁号，例如 `1.0.0 → 1.0.1 → 1.0.2`。同一版本的重新构建保持版本号不变。`src/version.hpp` 同时为 CMake、命令行和 Windows 构建包提供版本号。

程序版本与密文格式版本独立。

## 许可证

项目使用 [MIT 许可证](LICENSE)。Windows 静态构建包随附 OpenSSL 许可文件。
