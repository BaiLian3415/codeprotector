# CodeProtector 1.0.1stable 稳定版

This is the stable `1.0.1stable` release. Preview updates continue with a fourth numeric component.

CodeProtector supports conservative C++ protection through libclang and lexical-safe Go, Rust, and Java backends. Generated source remains buildable by the original project toolchain.

默认启用变量改名、局部类型别名改名、结构重组、局部控制流改写、字面量改写和注释清理。需要更紧凑的源码时，额外指定 `--compact`。

| 示例 | 原始源码 | 混淆结果 | 运行输出 |
| --- | --- | --- | --- |
| 只重组结构，保留原函数名、变量名和常量 | [structure.cpp](examples/structure.cpp) | [structure.obf.cpp](examples/structure.obf.cpp) | `2 2 6 5 0 7 8 2 2 2` |
| 斐波那契数列，默认 8 层路由 | [fibonacci.cpp](examples/fibonacci.cpp) | [fibonacci.obf.cpp](examples/fibonacci.obf.cpp) | `0 1 1 2 3 5 8 13 21 34` |
| 数字计分，含贯穿分支、结构化绑定和局部类型别名 | [branches.cpp](examples/branches.cpp) | [branches.obf.cpp](examples/branches.obf.cpp) | 依次输出 `A=15`、`B=26`、`C=30` |

## 快速开始

在 [GitHub Actions](https://github.com/BaiLian3415/codeprotector/actions/workflows/build.yml) 的成功构建中下载 `CodeProtector-1.0.1stable-windows-x64`，完整解压，保留 `libclang.dll` 和 `clang-resource` 目录。Windows 上处理带有标准库的源码需要安装 Visual Studio 的“使用 C++ 的桌面开发”工作负载和 Windows SDK。建议使用 x64 开发者 PowerShell。

包内 `examples` 目录包含三组示例的源码、混淆结果和可执行文件，另附 16 层的 `fibonacci.deep.cpp`。可先运行示例，再用自己的文件生成新源码。

```powershell
.\examples\structure.exe
.\examples\fibonacci.exe
.\examples\branches.exe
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

## Java 源码保护

Java 使用独立的保守后端处理普通字符串和字符字面量，并清理普通注释。文本块、Javadoc、许可证注释、Unicode 转义和标识符保持不变。

`sh
python tools/java_protector.py Input.java Output.java
`

该后端不改写 Java 标识符、注解和控制流。

## Rust 源码保护

Rust 使用独立的保守后端处理普通字符串、字节字符串、字符字面量和普通注释。原始字符串、生命周期标注、文档注释、许可证注释和标识符保持不变。

`sh
python tools/rust_protector.py input.rs output.rs
`

该后端不改写 Rust 标识符和控制流，复杂 Unicode 转义也会保留。

## Go 源码保护

在当前版本中，Go 使用独立的保守后端处理。它改写解释型字符串和字符字面量，并清理普通注释。原始字符串、Go 构建指令、许可证注释和标识符保持不变。

`sh
python tools/go_protector.py input.go output.go
`

该后端不改写 Go 标识符和控制流，适合先降低字面量与注释的可读性。

## Unified file entry

`tools/protect.py` selects a conservative backend by extension and supports C, C++, Go, Rust, and Java. C and C++ require an existing native executable through `--cpp-tool` or `CODEPROTECTOR_CPP`.

```powershell
python tools/protect.py input.cpp output.cpp --cpp-tool .\codeprotector.exe --seed 42
python tools/protect.py input.go output.go
python tools/protect.py input.rs output.rs
python tools/protect.py Input.java Output.java
```

The Go, Rust, and Java backends perform lexical-safe rewrites while preserving raw strings, documentation or license comments, and identifiers. Unknown extensions are rejected before any output is written.

## EXE safety inspection

`tools/pe_inspect.py` reads PE32 and PE32+ headers and reports architecture, sections, ASLR, NX, CFG, signing-directory, and debug-directory state.

```powershell
python tools/pe_inspect.py .\codeprotector.exe
```

The inspector is read-only. It does not pack, encrypt, or inject a runtime loader, so EXE handling remains auditable for the stable release.

## 1.0.1stable 的字面量保护

本版默认启用 `structure`。只想查看结构变化时，可以保留原名和常量，关闭附加路由层。

```powershell
.\codeprotector.exe obfuscate .\examples\structure.cpp .\examples\flat.cpp --passes structure --cfg-depth 0 --seed 42
cl /nologo /std:c++17 /EHsc /utf-8 .\examples\flat.cpp /Fe:flat.exe
.\flat.exe
```

对照示例中，原来的函数定义顺序是 `points → combine → main`，改写后是 `main → points → combine`。工具在需要时补充前置声明。`points` 的循环、跳过本轮、提前退出和两个返回点合入同一个 `switch`。整个文件生成 2 个分派区域、15 个基本块，文件中的排列顺序与实际执行顺序分离。

- **函数内部**会合并相邻的表达式、条件分支、普通循环、`return` 和 `throw`。每个区域最多 64 个基本块。条件只在需要判断时求值一次，`break` 和 `continue` 连接到各自所属循环的出口和下一轮入口。
- **局部对象**与依赖它的直线代码保留在同一作用域。内层 `for` 在初始化时声明的变量会在每次进入循环时重新创建，退出内层循环时按原规则销毁。无法把对象的生命周期完整保留在一个块中时，工具只改写其中可以独立处理的部分。
- **函数之间**按种子重排同一作用域中由纯空白分隔的普通非成员函数定义，每组最多 32 个。保留函数名和调用接口。遇到可能影响重载解析的同名引用、模板、属性、默认参数、推导返回类型或预处理边界时，会缩小或跳过重排范围。
- **两种控制流选项可以分开使用。** 默认先合并基本块，再由 `cfg` 处理剩余适合局部改写的位置。若要沿用上一版的五项变换，指定 `--passes rename,aliases,cfg,literals,comments`。要保留原控制流和函数顺序，指定 `--passes rename,aliases,literals,comments`。

## 局部控制流和命名选项

数字计分示例同时演示了新版的控制流、命名和字面量改写。下面的命令保留结构化绑定中的 `label`，其余可改写的局部变量和类型别名由固定种子生成新名字。

```powershell
.\codeprotector.exe obfuscate .\examples\branches.cpp .\examples\demo.cpp --cfg-depth 4 --seed 42 --keep label --compact
cl /nologo /std:c++17 /EHsc /utf-8 .\examples\demo.cpp /Fe:demo.exe
.\demo.exe
```

- **控制流改写**支持 `if (初始化语句; 条件)`、在 `if` 和 `while` 条件中声明变量、带标量声明条件的 `for`，以及范围 `for` 的单表达式循环体。保留范围本身、迭代器和引用绑定。条件只求值一次，`continue` 仍执行原来的递增表达式，`break` 跳过递增。
- **分支重排**按种子打乱可独立移动的 `switch` 分支。共用语句的标签和连续贯穿的 `case` 始终成组移动。自然执行到右花括号的末组留在最后。含共享声明、宏或无法确定归属的标签时跳过重排。
- **`--keep 名称`** 可以重复使用，按原拼写保留所有同名局部变量、形参、结构化绑定及类型别名。该选项需要启用 `rename` 或 `aliases`，也会阻止工具把保留的名字分配给生成的标识符。
- **`--compact`** 只压缩同一行中词法单元之间的空格和制表符。保留换行、宏调用、预处理指令及被保留的注释。压缩后再次分词，逐个核对所有词法单元的起止位置。8 层斐波那契示例使用此选项后从 3,745 字节减至 3,333 字节。

## 调整控制流深度

默认采用 8 层路由。在需要更复杂的控制流时，可以用 `--cfg-depth 16` 生成最高深度的版本。

```powershell
.\codeprotector.exe obfuscate .\main.cpp .\main.deep.cpp --cfg-depth 16 --seed 42
```

每层有两个出口，上一层的出口会影响下一层的选择。层的次序、状态编号和出口连接由种子决定。两条路径在汇合后仍指向同一个原始操作，原程序的条件只求值一次。循环的计数器属于本次调用，不会在递归或不同线程之间共享。

| `--cfg-depth` | 每个路由图的路径组合数 | 示例源码大小 |
| ---: | ---: | ---: |
| 0 | 1，无附加路由层 | 979 字节 |
| 8，默认 | 256 | 3,745 字节 |
| 16 | 65,536 | 6,390 字节 |

上表使用 `examples/fibonacci.cpp`、种子 `42`、默认变换和 LF 换行。深度为 d 时，每个路由图增加 2d 个 `case`，有 2ᵈ 种路径组合，每次分派只经过 d 层。测试会在生成的循环中记录完整路径并去重，验证连续 65,536 次分派能覆盖 16 层的全部组合。短循环或单次分支通常只经过其中一部分。路径组合数不能直接衡量逆向难度。

较大的深度会增加编译时间和运行开销，尤其是频繁执行的小循环。先用真实负载测试，再为热点文件选择较低深度。`--cfg-depth 0` 仍允许合并基本块和移动函数定义，同时跳过附加路由、局部声明条件改写和原有 `switch` 分支重排。

## 混淆选项

```text
codeprotector obfuscate 输入.cpp 输出.cpp [--passes rename,aliases,structure,cfg,literals,comments]
    [--cfg-depth 0..16] [--keep 名称] [--compact] [--seed N]
    [--std c++17|c++20|c++23] [-I 目录] [-D 名称[=值]]
```

| 变换 | 处理范围 |
| --- | --- |
| `rename` | 按 Clang 声明和引用关系改写局部变量、形参、函数模板参数、函数内标签及其 goto 引用、lambda 初始化捕获、局部枚举类型及常量和结构化绑定。保留函数名、全局变量、成员及无法可靠绑定的名字。 |
| `aliases` | 改写函数内的 `using` 和 `typedef` 类型别名及对应的引用。保留类成员别名和为匿名类或枚举命名的声明。 |
| `structure` | 将可合并的嵌套控制流和相邻语句放入共享分派区域，打乱基本块和符合条件的函数定义顺序。 |
| `cfg` | 改写适合的连续表达式、短函数、`if/else`、`for`、`while` 和 `do … while`，并重排独立的 `switch` 分支组。 |
| `literals` | 支持布尔值、浮点数、二、八、十、十六进制整数、数字分隔符、常见整数后缀及 C++23 尺寸后缀。浮点数会转换为等值的十六进制表示，并保留 `float`、`double` 和 `long double` 类型。保留整数类型选择规则以及零的空指针常量语义。改写可打印 ASCII 字符及字符串，保留编码前缀，常见简单转义会按种子在等值的八进制和十六进制表示之间选择。保留原始字符串和复杂转义，以及 `static_assert` 诊断文字。字符和字符串用户定义字面量会改写引号内的内容并保留后缀。 |
| `comments` | 移除普通注释并保留分隔空白和换行。保留带有 SPDX、Copyright、`@license`、`//!` 或 `/*!` 等标记的注释。 |

省略 `--passes` 时启用表中六项。指定时只执行列出的变换，启用 `structure` 或 `cfg` 即可设置 `--cfg-depth`。`--compact` 默认关闭。工具默认随机选择种子并打印各项改写数量。固定 `--seed` 可以在相同输入、版本、工具链和选项下复现输出，范围为 0 到 18446744073709551615。

例如，下面的命令会改写变量、函数顺序和控制流，按 C++20 解析，并指定项目头文件和宏。

```sh
codeprotector obfuscate src/main.cpp src/main.obf.cpp --std c++20 --passes rename,structure,cfg -I include -D FEATURE=1
```

默认标准为 C++17。`-I` 和 `-D` 可重复传入。编译时请保持相同的标准、头文件路径和宏定义，在原构建目标中用混淆文件**替换**对应的源文件，避免同时链接两份实现。

## 适用范围

- 每次只改写一个 UTF-8 主源文件，头文件保持原样。输入上限为 8 MiB 和 100 万个词法单元，压缩前的输出上限为 64 MiB。使用 `--compact` 时，压缩前的输出还需在 100 万个词法单元以内。
- 工具避开预处理指令、宏展开和未激活的条件编译分支。跳转标签、`if constexpr`、`if consteval` 等结构会限制控制流改写。不同文件的实际改写数量会有差异。
- 含递增表达式的 `for` 若使用类对象、引用或依赖模板参数的声明条件，保留循环头，继续处理适合的循环体。GCC 14 和 Clang 19 在条件对象的析构时机上有差异。测试分别用各编译器对照改写前后的行为。
- 写出前会在目标路径重新做 Clang 语法检查并核对解析到的头文件。参数错误返回 `2`，文件、解析、验证错误或没有可安全改写的内容返回 `3`，成功返回 `0`。可用 `--help` 查看命令。
- 语法检查无法证明所有编译配置下的行为一致。使用 `__FILE__`、源码位置、宏或编译器扩展的项目请在目标环境编译并运行原有测试。保留原始源码，分发前核对所需许可声明。
- 混淆提高阅读和修改源码的成本。编译器可能优化掉生成的状态机和常量表达式。请勿把密钥或凭据嵌入程序。

## 设计参考

- 根据 C++ 工作草案中的 [条件语句](https://github.com/cplusplus/draft/blob/main/source/statements.tex#L385-L408)、[switch 标签与贯穿](https://github.com/cplusplus/draft/blob/main/source/statements.tex#L456-L525) 和 [循环及对象生命周期](https://github.com/cplusplus/draft/blob/main/source/statements.tex#L619-L714) 划定可移动的语句范围。
- 根据 [整数类型候选表](https://github.com/cplusplus/draft/blob/main/source/lex.tex#L1379-L1458) 保留原后缀和大整数的进制类别，按 [非求值字符串规则](https://github.com/cplusplus/draft/blob/main/source/lex.tex#L2188-L2206) 保留诊断文字。
- 参考 Clang 的 [声明类型分类](https://github.com/llvm/llvm-project/blob/main/clang-tools-extra/clang-tidy/readability/IdentifierNamingCheck.cpp#L1160-L1276) 和 [词法单元拼接检查](https://github.com/llvm/llvm-project/blob/main/clang/lib/Lex/TokenConcatenation.cpp#L149-L212)，以及 Terser 的 [保留名称选项](https://github.com/terser/terser/blob/master/README.md#L98-L114)。本项目用 libclang 解析 C++，按声明位置绑定引用，压缩后重新核对词法边界。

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
