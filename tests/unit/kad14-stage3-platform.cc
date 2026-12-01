/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../../src/kad14/platform-policy.h"
#include <cassert>
#include <cstdio>
int main() {
  using namespace kad14;
  kad::platform::PlatformFactsV1 f{};
  f.arch="aarch64";f.os="linux";f.os_version="any";
  f.environment_valid=f.sets_valid=f.stable=f.hwcap_valid=f.hwcap2_valid=true;
  f.hwcap=2051;f.online={0};f.allowed={0};f.cpus={{0,0x480fd020,true,"test"}};
  for(unsigned variant=0;variant<16;++variant) for(unsigned rev=0;rev<16;++rev) {
    f.cpus[0].midr=0x480fd020u | (variant<<20) | rev;
    assert(detail::evaluate_platform(f)==Platform::qualified_920b);
    f.cpus[0].midr=0x480fd060u | (variant<<20) | rev;
    assert(detail::evaluate_platform(f)==Platform::qualified_950);
  }
  f.cpus[0].midr=0x480fd030;assert(detail::evaluate_platform(f)==Platform::denied);
  f.cpus[0].midr=0x410fd020;assert(detail::evaluate_platform(f)==Platform::denied);
  f.cpus[0].midr=0x480fd020;f.os="windows";assert(detail::evaluate_platform(f)==Platform::denied);
  f.os="linux";f.hwcap=0;assert(detail::evaluate_platform(f)==Platform::denied);
  f.hwcap=2051;f.stable=false;assert(detail::evaluate_platform(f)==Platform::unknown);
  std::puts("PASS: 512 exact CPU variant/revision vectors plus neighbor/vendor/OS/HWCAP/unstable negatives");
}
