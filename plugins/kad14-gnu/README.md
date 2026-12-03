# GNU GCC 的 G1 插件

`kad.so` 使用与 GNU GCC 14.3.0 配套的插件开发头构建。G1 的无符号条件运算派生自 openEuler GCC `b70584ea96ef5c9503b89a8a0b54234c9163d697` 的 `gcc/match.pd` 第 5867 至 5893 行，沿用 GPL-3.0-or-later。[实现与来源](g1.cc) · [许可证](../../LICENSES/GPL-3.0-or-later.txt)

插件的安装和启用命令见[客户手册](../../packaging/community-source/CUSTOMER.md)。前端回归用例见 [tests/kad14_gnu](../../tests/kad14_gnu)。
