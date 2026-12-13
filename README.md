# CodeProtector

用密码加密单个源码文件，或为源码、EXE、DLL 生成可独立验证的 Ed25519 签名。工具在本地运行，保留原文件，遇到同名输出会停止。单个原文件上限为 **256 MiB**。

## Windows 快速上手

在 [GitHub Actions](https://github.com/BaiLian3415/codeprotector/actions) 中打开对应提交的成功构建，在页面底部下载 `CodeProtector-windows-x64` 并解压。在解压目录打开 PowerShell，运行 `.\codeprotector.exe --help`。也可以按下方步骤自行编译。

### 加密和还原源码

假设当前目录有 `main.cpp`，依次执行以下命令。

```powershell
.\codeprotector.exe encrypt main.cpp main.cpp.cprotect
.\codeprotector.exe decrypt main.cpp.cprotect main.restored.cpp
```

加密时输入并确认新密码，解密时输入同一个密码。终端不显示密码字符。密码错误或密文校验不通过时，工具不会创建还原文件。可以用 `Get-FileHash main.cpp,main.restored.cpp` 比对两份文件。

**加密后原来的明文仍在磁盘上。** 分享或备份时只选需要的文件。请用密码管理器保存足够长的随机密码，丢失密码后本工具无法恢复明文。

### 给源码、EXE 或 DLL 签名

先在自己控制的目录生成一次密钥对。私钥使用单独的密码加密，请保存在仓库之外。示例把密钥放在当前用户的主目录。

```powershell
.\codeprotector.exe keygen "$HOME\signing-private.pem" "$HOME\signing-public.pem"
.\codeprotector.exe sign app.exe "$HOME\signing-private.pem" app.exe.sig
.\codeprotector.exe verify app.exe "$HOME\signing-public.pem" app.exe.sig
```

把 `app.exe` 换成 `plugin.dll` 或 `main.cpp` 即可对其他文件使用同一流程。每个版本使用新的签名文件名。

- 发布者分发文件和对应的 `.sig`，私钥及其密码只留在签名端。
- 接收者从独立的可信渠道获取公钥，或核对公钥的 SHA-256 指纹。攻击者如果能一起替换公钥、文件和签名，就可以让替换后的组合通过验证。
- 签名覆盖文件的全部字节。换行转换、重新编译、添加 Windows 证书签名都会改变文件内容，请在最终发布文件上签名。文件名、路径和权限不参与签名。
- 验签通过表示文件与所用公钥和签名相符。工具不会运行待检文件，也不判断文件是否安全。此处使用独立签名，Windows 属性页不会因此添加 [Authenticode 发布者证书](https://learn.microsoft.com/windows-hardware/drivers/install/authenticode)。

## 构建和测试

需要 C++17 编译器、OpenSSL 3 的开发文件和 CMake 3.20 以上版本。集成测试使用 Python 3.8 以上版本的标准库。仅构建程序可在配置时加 `-DBUILD_TESTING=OFF`。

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

| 退出码 | 含义 |
| --- | --- |
| 0 | 操作成功，或签名验证通过 |
| 1 | 签名长度错误，或文件、签名、公钥不匹配 |
| 2 | 命令格式错误 |
| 3 | 其他错误，如密码错误、密钥格式无效、文件过大或目标已存在 |

自动发布时仅在 `verify` 返回 0 后继续，并确保被验证的文件在使用前不会被替换。

## 格式与限制

| 数据 | v1 格式 |
| --- | --- |
| 密文 | 8 字节标识（ASCII `CPROTEC` 和版本字节 `01`）、16 字节随机盐、12 字节随机 nonce、等长密文、16 字节 GCM 标签 |
| 文件密钥 | PBKDF2-HMAC-SHA256，600,000 次迭代，输出 32 字节 |
| 加密 | AES-256-GCM，前 36 字节作为附加认证数据。通过认证后才创建输出文件 |
| 密钥 | Ed25519，加密 PKCS#8 PEM 私钥和 SPKI PEM 公钥。密钥文件上限为 64 KiB |
| 签名 | 64 字节原始 Ed25519 签名，兼容 OpenSSL 3 |

工具在内存中处理整个文件。请在可信目录中操作，避免处理中修改文件。Linux 新建文件的权限至多为 `0600`，Windows 使用所在目录的访问控制。解密后的文件需按原项目要求设置权限。工具不会隐藏文件大小，也不提供运行时防反编译功能。

使用 OpenSSL 3 复核签名时可以执行以下命令。

```sh
openssl pkeyutl -verify -pubin -inkey signing-public.pem -rawin -in app.exe -sigfile app.exe.sig
```

## 许可证

项目使用 [MIT 许可证](LICENSE)。Windows 静态构建包随附 OpenSSL 许可文件。
