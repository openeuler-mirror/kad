# KAD 安装与使用

KAD 能根据编译场景自动选择适用优化，降低调优成本，提升生成程序的运行效率。

## 安装

KAD RPM 适用于原生 AArch64 Linux。准备包含兼容接入的 GCC4OE 14.3.1，或与插件配套的 GNU GCC 14.3.0。已有任一套兼容工具链即可使用一个 KAD RPM。以下命令中的 `gcc` 须指向所选工具链。

GNU 配套工具链的源码配方是 `packaging/gnu14-devel/gcc-gnu14-kad-devel.spec`，上游版本 14.3.0、配方 Release 2，默认驱动为 `/opt/kad-toolchains/gnu14/bin/gcc`。从 KAD RPM 提供方取得其构建时使用的工具链二进制，或在自有工具链上重新构建 KAD。插件按实际使用的 C、C++、Fortran 和 LTO 编译器角色核对 ELF Build ID；相同版本的独立构建也需要核对。

GCC4OE 需要包含对应扩展接口的 14.3.1 编译器。源码基线、配套补丁和构建步骤见 `packaging/oe-extension-devel/README.md`。其中 `gcc-oe14-extension-devel-1-7` 提供构建所需的头文件，使用时还需同一接口的编译器。发行仓中的二进制包名、完整版本和下载渠道须由实际发行方公布。

本版在鲲鹏 920B 和 950 上支持自动增强。其他 AArch64 处理器可在满足安装依赖时安装此包，编译使用原生优化。下面的首用检查验证实际增强，请在受支持的处理器上执行。

从已配置的可信软件源执行 `sudo dnf install kad`。如安装本地 RPM，请先按发行方说明配置可信公钥，再执行：

```bash
read -erp '已下载的 KAD RPM 路径: ' kad_rpm
kad_rpm=$(realpath -e -- "$kad_rpm") &&
    sudo dnf --setopt=localpkg_gpgcheck=1 install "$kad_rpm"
```

安装后，以普通用户执行 `kadctl package current`，确认报告 `PACKAGE_ACTIVE`。换包后重新检查。若激活或登记失败，先按状态提示核对安装配置。

## 启用与验证

先在空目录准备一个仅用于检查编译、链接和运行的小程序：

```bash
cat > main.c <<'EOF'
#include <stdio.h>

int main(void)
{
    return puts("ok") == EOF;
}
EOF
```

**GCC4OE** 在安装后自动接入。运行随包首用检查，再编译示例：

```bash
bash /usr/share/kad/first-use/kad-first-use.sh oe gcc &&
    gcc -O3 -mcpu=native main.c -o app &&
    ./app
```

**GNU GCC** 使用标准插件选项。首用检查会先核对实际 C 前端是否配套，再验证样例确实生效：

```bash
bash /usr/share/kad/first-use/kad-first-use.sh gnu gcc &&
    gcc -O3 -fplugin=/usr/lib64/kad/kad.so main.c -o app &&
    ./app
```

首用命令退出 0 表示通过，示例程序应输出 `ok`。失败时按提示检查软件包、编译器和处理器。如脚本给出诊断文件路径，可在本机查看详细错误。示例执行返回 125 时，请核对当前运行环境是否支持该构建。应用工程继续使用自己的正常选项。

## 不兼容与部署

GCC4OE 可加 `-fkad=off` 使用编译器原生优化。GNU 如果直接指定插件，失配或卸载后应移除 `-fplugin`。需要自动回退的 GNU 工程可用 CMake 3.20 及以上版本和 Unix Makefiles 或 Ninja，将 `/usr/share/kad/cmake/KADGNU.cmake` 复制到项目的 `cmake/`，并在定义源码目标 `app` 后加入：

```cmake
include(cmake/KADGNU.cmake)
kad_gnu_enable(TARGETS app)
```

若同一工程的多个目标共同生成程序，请在这些目标均已定义后，一次列出参与编译和链接的本地目标。例中 `core` 为静态库，`app` 为使用它的可执行程序。工程已启用 LTO 时使用以下调用，并保留工程原有的 LTO 编译和链接设置：

```cmake
kad_gnu_enable(LTO TARGETS core app)
```

使用普通编译的多目标工程可写为 `kad_gnu_enable(TARGETS core app)`。CMake 配置时显示 `KAD GNU: enabled` 表示使用配套插件，`KAD GNU: native` 表示使用原生配置。如果 GCC 升级或重建后失配，恢复增强需换回配套工具链或用对应开发头重编配套插件。若链接诊断要求重编，请从源码重建相关对象、静态库和程序。

目标机无需安装 KAD。部署前请在实际目标环境按预期输入验证产物，确认处理器、系统和运行库满足构建要求。面向不同目标构建时，按目标选择编译参数并重新从源码编译。分发产物时，按其中代码的许可证要求保留相应通知，随包许可证位于 `/usr/share/licenses/kad/`。

## 卸载与保留状态

卸载前请让正在使用该组件的编译结束，并在确认相关项目可解除固定后，释放其固定引用。用创建时的项目名运行 `sudo kadctl project unpin --state-root /var/lib/kad --project PROJECT_ID`，然后重试 `sudo dnf remove kad`。报告 `PACKAGE_BUSY` 时组件仍可使用。状态完整性检查失败时，保留错误输出和状态备份，请管理员修复状态后再重试。

RPM 会移除其拥有的程序和组件。管理状态位于 `/var/lib/kad`，卸载后保留，用于恢复和重新安装。永久清理前应确认包已卸载、没有编译或项目再引用这些代，并备份需要保留的状态。
