# Source and license inventory

The table identifies the sources and notices included in the KAD source package. Each input retains the license terms in its source files.

| Input | Source and notice |
| --- | --- |
| Provider registration and loader | The loader implements `include/kad14/oe-provider.h`. Its sources are `core/snapshot/oe-provider.inc` and `core/snapshot/native14.cc`. |
| GCC4OE development files and extensions | The [development package recipe](../oe-extension-devel/README.md) identifies the upstream openEuler GCC revision, included patch and expected compiler tree. The development RPM carries the generated headers, file hashes and GCC notices. The driver and frontend libraries in `plugins/kad14-oe/` derive from the GCC4OE integration and build against those headers. |
| KAD Core, installation tools, interfaces and packaging | `src/kad14/`, `core/`, `tools/`, `adapters/`, `include/` and the packaging sources carry their source declarations. The package includes the [GPL-3.0-or-later text](../../LICENSES/GPL-3.0-or-later.txt). |
| GNU G1 pass | [g1.cc](../../plugins/kad14-gnu/g1.cc) implements the restricted unsigned case of a rule in openEuler GCC `gcc/match.pd`, lines 5867–5893 at `b70584ea96ef5c9503b89a8a0b54234c9163d697`. The implementation retains GPL-3.0-or-later. |
| KAD classifier and configuration | The [training program](../../src/kad14/train-list-model.py) generates its own samples. Its [manifest](../../src/kad14/list-model.json) identifies the inputs and generated weights. The [weights header](../../src/kad14/list-model-weights.h) declares GPL-3.0-or-later. |
| Generated target code | The [source and generator inventory](../../guard/PROVENANCE.md) identifies the code covered by the [MIT license](../../guard/LICENSE). When distributing a program containing a copy or substantial portion of that code, include the copyright and permission notice. The RPM installs it at `/usr/share/licenses/kad/MIT-guard.txt`. |
| JSON for Modern C++ | The build uses `nlohmann_json::nlohmann_json` from the distribution development package. [openEuler 24.03 LTS SP3 AArch64 EPOL](https://repo.openeuler.org/openEuler-24.03-LTS-SP3/EPOL/main/aarch64/Packages/) supplies `nlohmann-json-devel-3.11.2-2.oe2403sp3`. The [upstream MIT notice](https://github.com/nlohmann/json/blob/v3.11.2/LICENSE.MIT) is [included in Source0](../../third_party/nlohmann/LICENSE.MIT) and installed with the RPM. |
| Build-provided GNU GCC, plugin headers and OpenSSL | The [GNU SDK recipe](../gnu14-devel/README.md) uses the upstream GCC 14.3.0 archive and its recorded SHA-512. The compiler SDK binaries, OpenSSL and other system build dependencies are supplied separately. |

Source0 includes product and test sources, test data and notices. The generated `release/source0-provenance.json` records the source revision, member paths, modes and digests, and the recipe inputs. To check the archive, compare the recorded members with the selected Git revision and verify the archive SHA-256 against the separately recorded release digest. [Build instructions](README.md)
