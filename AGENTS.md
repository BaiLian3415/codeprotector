# CodeProtector 版本规则

每次交付一次更新，运行一次 `python tools/bump_patch.py`，只把补丁号加 1。例如 `1.0.1` → `1.0.2`。同一次更新中修正测试、重新编译或打包时保持版本号不变。

版本号统一来自 `src/version.hpp`。交付前检查 `codeprotector --version` 和构建包的版本是否一致。
