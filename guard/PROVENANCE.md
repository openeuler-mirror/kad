# 生成代码的来源与许可

`platform/target_guard.c`、`platform/target_guard.h`、`platform_resource.py`、`generate.py` 和公开接口 `include/kad/guard.h` 使用 MIT 许可。同一许可覆盖生成的策略头文件、符号头文件、目标汇编和 `view.cc`。分发含这些代码的副本或实质部分时，应随附完整的版权及许可声明。[MIT 许可证](LICENSE)

这些实现使用 Linux 已公开的平台接口。技术依据包括 [Linux arm64 CPU feature registers](https://docs.kernel.org/arch64/cpu-feature-registers.html)、[Linux arm64 ELF HWCAP](https://docs.kernel.org/arch64/elf_hwcaps.html) 和 [GNU binutils 对 init_array 优先级的说明](https://sourceware.org/legacy-ml/binutils/2019-09/msg00265.html)。
