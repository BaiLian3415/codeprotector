# CodeProtector 1.0.0stable

CodeProtector 只做 C++ 源码混淆。输入一个 `.cpp` 文件，输出可用原项目工具链编译的 C++ 源码。生成的程序沿用原项目的头文件和库，不需要 CodeProtector、libclang、密码或解密步骤。

默认同时启用变量重命名、控制流改写、字面量改写和注释清理。可直接对照 [原始示例](examples/fibonacci.cpp) 与 [混淆结果](examples/fibonacci.obf.cpp)。两者均输出 `0 1 1 2 3 5 8 13 21 34`。

## 快速开始

在 [GitHub Actions](https://github.com/BaiLian3415/codeprotector/actions/workflows/build.yml) 的成功构建中下载 `CodeProtector-1.0.0stable-windows-x64`，完整解压，保留 `libclang.dll` 和 `clang-resource` 目录。Windows 上处理带有标准库的源码需要安装 Visual Studio 的“使用 C++ 的桌面开发”工作负载和 Windows SDK。建议使用 x64 开发者 PowerShell。

先运行包内已经编译好的示例，或用自己的文件生成新源码。

```powershell
.\examples\fibonacci.exe
.\codeprotector.exe --version
.\codeprotector.exe obfuscate .\main.cpp .\main.obf.cpp --seed 42
cl /nologo /std:c++17 /EHsc /utf-8 .\main.obf.cpp /Fe:main.exe
.\main.exe
```

在 Linux 的仓库根目录完成下方构建后，可以这样运行。

```sh
./build/codeprotector obfuscate examples/fibonacci.cpp examples/demo.cpp --seed 42
g++ -std=c++17 -O2 examples/demo.cpp -o build/demo
./build/demo
```

混淆器会解析输入和生成的源码，不会自动执行用户程序。输出路径必须是**尚不存在的新文件**，推荐与输入放在同一目录。再次运行示例时请换一个输出文件名。

## 混淆选项

```text
codeprotector obfuscate 输入.cpp 输出.cpp [--passes rename,cfg,literals,comments] [--seed N] [--std c++17|c++20|c++23] [-I 目录] [-D 名称[=值]]
```

| 变换 | 处理范围 |
| --- | --- |
| `rename` | 根据 Clang 声明和引用关系，为局部变量和形参生成不同的标识符。保留函数名、全局变量、成员和无法可靠绑定的名字。 |
| `cfg` | 改写控制流图。为连续表达式及常规 `for`、`while`、`do … while` 生成状态分派和打乱顺序的 `case`，将适合的 `if/else` 改写成单次求值的分支。保留对象的声明作用域和循环跳转目标。 |
| `literals` | 将支持的十进制 `int` 字面量改写成等值常量表达式，保留零的空指针常量语义。使用固定宽度的转义表示普通 ASCII 字符串，跳过原始字符串、用户定义后缀及复杂转义。 |
| `comments` | 移除普通注释并保留分隔空白和换行。保留带有 SPDX、Copyright、`@license`、`//!` 或 `/*!` 等标记的注释。 |

省略 `--passes` 时启用全部四项。指定时只执行列出的变换。默认随机选择种子并打印各项改写数量。固定 `--seed` 可以在相同输入、工具链和预处理配置下复现输出，范围为 0 到 18446744073709551615。

例如，只改写变量和控制流，按 C++20 解析，并指定项目头文件和宏。

```sh
codeprotector obfuscate src/main.cpp src/main.obf.cpp --std c++20 --passes rename,cfg -I include -D FEATURE=1
```

默认标准为 C++17。`-I` 和 `-D` 可重复传入。编译时请保持相同的标准、头文件路径和宏定义，在原构建目标中用混淆文件**替换**对应的源文件，避免同时链接两份实现。

## 适用范围

- 每次只改写一个 UTF-8 主源文件，头文件保持原样。输入上限为 8 MiB 和 100 万个词法单元，输出上限为 64 MiB。
- 工具避开预处理指令、宏展开和未激活的条件编译分支。带跳转标签、声明条件、`if constexpr` 等结构的区域会按适用性跳过控制流改写。不同文件的实际改写数量会有差异。
- 写出前会在目标路径重新做 Clang 语法检查并核对解析到的头文件。参数错误返回 `2`，文件、解析、验证错误或没有可安全改写的内容返回 `3`，成功返回 `0`。可用 `--help` 查看命令。
- 语法检查无法证明所有编译配置下的行为一致。使用 `__FILE__`、源码位置、宏或编译器扩展的项目请在目标环境编译并运行原有测试。保留原始源码，分发前核对所需许可声明。
- 混淆提高阅读和修改源码的成本。编译器可能优化掉生成的状态机和常量表达式。请勿把密钥或凭据嵌入程序。

## 从源码构建

需要 CMake 3.20 及以上、C++17 编译器、同一套 LLVM/Clang 和 libclang 开发文件，运行测试还需要 Python 3.8 及以上。建议使用 LLVM 18 或更新版本。可用 `-DCLANG_EXECUTABLE=路径` 选择 Clang。

### Ubuntu 24.04

```sh
sudo apt-get update
sudo apt-get install -y cmake g++ clang-18 libclang-18-dev python3
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCLANG_EXECUTABLE=/usr/bin/clang-18
cmake --build build --parallel
ctest --test-dir build -C Release --output-on-failure
```

### Windows x64

准备 Visual Studio 2022 或更新版，并安装包含 `clang-c/Index.h`、`libclang.lib`、`libclang.dll` 和 `clang++.exe` 的 LLVM x64 工具链。Visual Studio 2026 的新版标准库需要 Clang 22 或更高版本。Windows 自动构建使用 [LLVM 22.1.8](https://github.com/llvm/llvm-project/releases/tag/llvmorg-22.1.8)，下载后先核对 SHA-256。在开发者 PowerShell 中执行以下命令。

```powershell
cmake -S . -B build -A x64 "-DCLANG_EXECUTABLE=$env:ProgramFiles\LLVM\bin\clang.exe"
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
cmake --install build --config Release --prefix dist
.\dist\codeprotector.exe --version
```

自动构建会额外使用安装目录中的工具生成示例、编译并核对输出，再将示例和 SHA-256 校验文件一并打包。

## 版本和许可

本版只保留 `obfuscate`、`--help` 和 `--version`。旧版加解密、签名、验签及密钥管理功能已移除。处理历史文件请使用 [1.0.12 对应的代码](https://github.com/BaiLian3415/codeprotector/tree/12fde65b1a77a1554cddd17de46bc08e1773ab596a4f1721e97399bd8a385ae0)。

项目采用 [MIT 许可证](LICENSE)。Windows 包附带的 LLVM 组件适用 [Apache 2.0 with LLVM Exceptions](third_party/LLVM-LICENSE.txt)。
