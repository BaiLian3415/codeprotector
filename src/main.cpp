#include "files.hpp"
#include "protector.hpp"
#include "version.hpp"

#include <algorithm>
#include <charconv>
#include <iostream>
#include <optional>
#include <random>
#include <stdexcept>
#include <string_view>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {
namespace fs = std::filesystem;

void print_usage(std::ostream& out) {
    constexpr std::string_view version = CODEPROTECTOR_VERSION;
    out << "CodeProtector " << version;
    if (version.find("stable") == version.npos) out << " （预发布版）";
    out << R"(  |  C++ 源码混淆

  codeprotector obfuscate 输入.cpp 输出.cpp [选项]
  codeprotector --version

默认启用六项变换。输出为可直接编译的 C++ 源码，不覆盖已有文件。
  --passes rename,aliases,structure,cfg,literals,comments
                                         依次为变量改名、类型别名改名、结构重组、
                                         局部控制流、字面量和注释清理。只启用列出的变换
  --keep 名称                            保留指定的变量名或类型别名，可重复
  --compact                              额外压缩同行空白，保留换行并核对词法单元
  --cfg-depth N                          路由层数 0 到 16，默认 8，0 为无附加路由层
  --seed N                               固定无符号 64 位种子以复现结果
  --std c++17|c++20|c++23                指定 C++ 标准，默认 c++17
  -I 目录                                添加头文件搜索目录，可重复
  -D 名称[=值]                           添加预处理宏，可重复

示例
  codeprotector obfuscate main.cpp main.obf.cpp --seed 42
  codeprotector obfuscate main.cpp main.flat.cpp --passes structure --cfg-depth 0
  codeprotector obfuscate main.cpp main.obf.cpp --passes rename,cfg --cfg-depth 16
  codeprotector obfuscate branches.cpp demo.cpp --keep label --compact --seed 42
)";
}

void select_passes(cp::Options& options, std::string_view list) {
    options.rename = options.aliases = options.structure = false;
    options.cfg = options.literals = options.comments = false;
    for (;;) {
        const auto comma = list.find(',');
        const auto name = list.substr(0, comma);
        if (name == "rename" && !options.rename) options.rename = true;
        else if (name == "aliases" && !options.aliases) options.aliases = true;
        else if (name == "structure" && !options.structure) options.structure = true;
        else if (name == "cfg" && !options.cfg) options.cfg = true;
        else if (name == "literals" && !options.literals) options.literals = true;
        else if (name == "comments" && !options.comments) options.comments = true;
        else throw std::invalid_argument("变换名称为空、重复或不受支持");
        if (comma == std::string_view::npos) return;
        list.remove_prefix(comma + 1);
    }
}

bool identifier(std::string_view name) {
    // Accept UTF-8 names verbatim. Match declaration spellings, never patterns.
    if (name.empty() || (name.front() >= '0' && name.front() <= '9')) return false;
    return std::all_of(name.begin(), name.end(), [](unsigned char c) {
        return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c >= 128;
    });
}

cp::Options parse_options(const std::vector<fs::path>& args) {
    cp::Options options;
    bool passes_set = false, std_set = false, depth_set = false;
    std::optional<std::uint64_t> seed;
    for (std::size_t i = 4; i < args.size();) {
        const auto& option = args[i++];
        if (option == "--compact") {
            if (options.compact) throw std::invalid_argument("--compact 不能重复");
            options.compact = true;
            continue;
        }
        if (i >= args.size() || args[i].empty()) {
            throw std::invalid_argument("选项缺少参数");
        }
        const auto value = args[i++].u8string();
        if (option == "--seed" && !seed) {
            std::uint64_t n = 0;
            const auto* end = value.data() + value.size();
            const auto parsed = std::from_chars(value.data(), end, n);
            if (parsed.ec != std::errc{} || parsed.ptr != end) {
                throw std::invalid_argument("种子必须是无符号 64 位十进制整数");
            }
            seed = n;
        } else if (option == "--cfg-depth" && !depth_set) {
            const auto* end = value.data() + value.size();
            const auto parsed = std::from_chars(value.data(), end, options.cfg_depth);
            if (parsed.ec != std::errc{} || parsed.ptr != end || options.cfg_depth > cp::max_cfg_depth) {
                throw std::invalid_argument("CFG 路由层数必须是 0 到 16 之间的十进制整数");
            }
            depth_set = true;
        } else if (option == "--passes" && !passes_set) {
            select_passes(options, value);
            passes_set = true;
        } else if (option == "--keep") {
            if (!identifier(value) || !options.keep.insert(value).second) {
                throw std::invalid_argument("--keep 需要一个不重复的标识符");
            }
        } else if (option == "--std" && !std_set) {
            if (value != "c++17" && value != "c++20" && value != "c++23") {
                throw std::invalid_argument("仅支持 c++17、c++20 和 c++23");
            }
            options.standard = value;
            std_set = true;
        } else if (option == "-I" && value.front() != '-') {
            options.includes.push_back(value);
        } else if (option == "-D" && value.front() != '-' &&
                   value.find_first_of("\r\n") == std::string::npos) {
            options.defines.push_back(value);
        } else {
            throw std::invalid_argument("选项无效或重复");
        }
    }
    if (depth_set && !options.cfg && !options.structure) {
        throw std::invalid_argument("--cfg-depth 需要在 --passes 中启用 structure 或 cfg");
    }
    if (!options.keep.empty() && !options.rename && !options.aliases) {
        throw std::invalid_argument("--keep 需要在 --passes 中启用 rename 或 aliases");
    }
    if (seed) {
        options.seed = *seed;
    } else {
        std::random_device random;
        options.seed = (static_cast<std::uint64_t>(random()) << 32) | random();
    }
    return options;
}

int run(const std::vector<fs::path>& args) {
    if (args.size() == 2 && args[1] == "--version") {
        std::cout << "CodeProtector " CODEPROTECTOR_VERSION "\n";
        return 0;
    }
    if (args.size() == 2 && (args[1] == "--help" || args[1] == "-h")) {
        print_usage(std::cout);
        return 0;
    }
    if (args.size() < 4 || args[1] != "obfuscate" ||
        args[2].empty() || args[3].empty() ||
        args[2].native().front() == '-' || args[3].native().front() == '-') {
        print_usage(std::cerr);
        return 2;
    }
    const auto options = parse_options(args);
    const auto input = fs::absolute(args[2]);
    const auto output = fs::absolute(args[3]);
    if (fs::exists(fs::symlink_status(output))) {
        throw std::runtime_error("输出文件已存在，请换一个文件名");
    }
    const auto source = cp::read_source(input);
    const auto result = cp::obfuscate(input, output, source, options);
    cp::require_unchanged(input, source);
    cp::save_source(output, result.source);
    std::cout << "混淆完成，已通过 Clang 语法检查。种子 " << options.seed
              << "\n重命名 " << result.symbols << "，CFG 区域 " << result.regions
              << "，字面量 " << result.literals << "，移除注释 " << result.comments << "\n";
    if (result.switches) std::cout << "重排 switch " << result.switches << "\n";
    if (result.flattened) {
        std::cout << "结构重组 " << result.flattened << " 个区域，" << result.blocks << " 个基本块\n";
    }
    if (result.moved) std::cout << "移动函数定义 " << result.moved << "\n";
    if (result.aliases) std::cout << "类型别名改名 " << result.aliases << "\n";
    if (options.compact) std::cout << "压缩空白 " << result.compacted_bytes << " 字节\n";
    if (result.regions > result.switches && options.cfg_depth) {
        std::cout << "CFG 路由深度 " << options.cfg_depth << "，每个路由图的路径组合数 "
                  << (1ull << options.cfg_depth) << "\n";
    }
    return 0;
}
}  // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
    struct ConsoleEncoding {
        UINT output = GetConsoleOutputCP();
        ConsoleEncoding() { if (output) SetConsoleOutputCP(CP_UTF8); }
        ~ConsoleEncoding() { if (output) SetConsoleOutputCP(output); }
    } encoding;
#else
int main(int argc, char** argv) {
#endif
    try {
        return run(std::vector<fs::path>(argv, argv + argc));
    } catch (const std::invalid_argument& error) {
        std::cerr << error.what() << '\n';
        print_usage(std::cerr);
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "错误：" << error.what() << '\n';
        return 3;
    }
}
