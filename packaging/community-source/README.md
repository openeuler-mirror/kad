# KAD 源码包构建

本配方从一个固定的源码版本生成 `kad` 产品 RPM 及 SRPM。构建机需要 GCC4OE 和 GNU GCC 两族匹配的开发接口。安装产品只需其中一族兼容编译器。[安装与使用](CUSTOMER.md)

## 准备源码包

在所选源码版本的仓库根目录运行以下命令。将占位符替换为实际版本、开发包和编译器路径。`--source-ref` 接受完整的 40 位提交 ID 或显式的 `refs/tags/...`。输出目录须位于源码树外且尚不存在。

```sh
python3 packaging/community-source/prepare-customer-rpm.py \
  --source /absolute/kad-source --distdir /absolute/new-kad-dist \
  --source-ref '<完整的40位Git提交ID>' --publication community \
  --service-key \
  --bundle-version 1.0.0 --component-version '<component-version>' \
  --rpm-release '<release>' \
  --oe-buildrequires '<OE-development-package-or-capability>' \
  --gnu-buildrequires '<GNU-development-package-or-capability>' \
  --oe-gcc /installed/oe/bin/gcc --oe-gxx /installed/oe/bin/g++ \
  --oe-gfortran /installed/oe/bin/gfortran \
  --gnu-gcc /installed/gnu/bin/gcc --gnu-gxx /installed/gnu/bin/g++ \
  --gnu-gfortran /installed/gnu/bin/gfortran
```

命令生成 `README.md`、`README.en.md`、`kad.spec` 和 `kad-<bundle-version>.tar.gz`。最后一个文件是 Source0。`--topdir /absolute/fresh-rpmbuild` 可替代 `--distdir`，生成标准 RPM 构建目录。归档版本、组件版本与 RPM 版本分别管理，`--rpm-version` 默认 `14.3.0`。

源码、SPEC 和 README 模板读取自所选 Git 提交。`release/source0-provenance.json` 记录提交、引用对象、归档成员的模式及摘要、生成输入和 SPEC 摘要。生成器输出最终 Source0 与 SPEC 的 SHA-256。要复核字节是否一致，使用相同的 Python、zlib、Git 源对象、配方输入和签名模式重新生成并比对摘要。[源码与许可清单](SOURCE-PROVENANCE.md)

## 构建依赖

- `nlohmann-json-devel >= 3.11.2` 提供 `nlohmann_json::nlohmann_json` CMake 目标，可从 openEuler 24.03 LTS SP3 AArch64 EPOL 安装。
- GCC4OE 适配库需要 `gcc-oe14-extension-devel = 1`。配方从固定的公开 GCC4OE 修订和随附补丁生成开发头。openEuler 14.3.1 工具集还需要匹配的 `gcc-toolset-14-libgcc` 及提供 `libisl.so.23` 的发行包。[GCC4OE 开发包](../oe-extension-devel/README.md)
- GNU 插件需要 `kad-build-gnu-devel = 14.3.0`。从 GNU 官方归档构建的 `gcc-gnu14-kad-devel` 提供三种语言的驱动和匹配的插件头。[GNU 开发包](../gnu14-devel/README.md)

社区配方要求指定两族全部六个编译器路径，以及在目标构建环境可解析的 `--oe-buildrequires` 和 `--gnu-buildrequires`。每个包或能力单列一个参数。有其他配套的 GCC4OE 14.3.1 开发头时，可重复传入 `--oe-extension-variant-include /path/to/include`，一并构建对应的适配库实现。`--oe-extension-cxx` 可指定构建这些适配库的 C++ 编译器。同族驱动须来自匹配安装。GNU 插件头默认通过所选编译器查找，也可用 `kad_gnu_plugin_include` 指定。`--jobs` 和 RPM 并行宏控制构建并行度。

需要覆盖编译器路径时，生成签名请求与验签封包须传入相同的 `kad_oe_*` 和 `kad_gnu_*` 宏。以下示例覆盖 GCC4OE 的三个驱动路径。

```sh
rpmbuild -bc \
  --define '_topdir /absolute/fresh-rpmbuild' \
  --define '_sourcedir /absolute/new-kad-dist' \
  --define 'kad_oe_gcc /installed/oe/bin/gcc' \
  --define 'kad_oe_gxx /installed/oe/bin/g++' \
  --define 'kad_oe_gfortran /installed/oe/bin/gfortran' \
  --define 'kad_release_public_key /absolute/trusted-public.pem' \
  --define 'kad_release_key_sha256 <trusted-DER-SHA256>' \
  --define 'kad_unsigned_request_dir /absolute/kad-signing-request' \
  /absolute/new-kad-dist/kad.spec
```

## 签名与独立重建

制作 SRPM 无需组件签名密钥。上例的 `--service-key` 模式在 Source0 中写入 `release/signing-policy.json`。构建和封包使用从可信渠道取得的 Ed25519 公钥及独立记录的 DER 公钥 SHA-256 指纹，签名节点使用私钥生成分离签名。[生成请求、签名与封包命令](RELEASE-SIGNING.md)

对含 `release/signer.pem` 的归档公钥模式，维护者可在隔离的环境中用独立密钥重建。以下命令使用临时生成的密钥。

```sh
umask 077
key_dir=$(mktemp -d)
trap 'rm -f "$key_dir/maintainer.pem"; rmdir "$key_dir"' EXIT
openssl genpkey -algorithm ED25519 -out "$key_dir/maintainer.pem"
rpmbuild --rebuild /absolute/kad.src.rpm \
  --define '_topdir /absolute/fresh-rpmbuild' \
  --define "kad_maintainer_signing_key $key_dir/maintainer.pem"
```

重建 RPM 使用该密钥派生的公钥。在独立环境中安装和验证重建的 RPM。

## 构建测试

在原生 Linux 上使用 CMake 3.20 及以上版本，安装 OpenSSL 和 nlohmann-json 3.11.2 或以上版本的开发文件，指定配套的 GCC4OE 14.3.1 编译器和新的输出目录。以下命令构建 libkad-core.so，检查导出符号并运行单元测试。

```sh
CC=/path/to/gcc14/bin/gcc CXX=/path/to/gcc14/bin/g++ python3 tests/kad14_core/isolation.py /absolute/new-isolation-output
```

更新组件时使用新的组件和包版本，重新构建并签名完整 RPM。更新或回退期间，正在运行的编译仍需使用启动时的组件版本。[组件 API 兼容要求](../../adapters/oe/API-COMPATIBILITY.md)


## SDK bundle 工具

产品 RPM 的安装和卸载使用 `kadctl package`。需要管理独立 SDK bundle 时，在配置了管理工具的构建目录运行 `cmake --build <目录> --target kadctl-bundle`。此工具使用 bundle 自己的 RPM 数据库，默认接受 `/opt/kad-bundles/<名称>` 下的安装。已有 bundle 可在配置时通过 `-DKAD_SDK_BUNDLE_PREFIX=<完整前缀>` 指定其签名清单对应的目录。
