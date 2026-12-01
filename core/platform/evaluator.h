/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "kad/platform.h"
#include <nlohmann/json.hpp>
namespace kad::platform {
using json=nlohmann::json;
struct CpuIdentityV1 { unsigned id; uint64_t midr; bool valid; std::string source; };
struct PlatformFactsV1 {
  std::string source, arch, os, os_version, role, triple, abi, endian, isa, profile, profile_source;
  bool environment_valid=false, sets_valid=false, stable=false, hwcap_valid=false, hwcap2_valid=false;
  bool target_valid=false, toolchain_valid=false;
  std::string toolchain_family, toolchain_identity, toolchain_host, toolchain_target;
  uint64_t hwcap=0, hwcap2=0;
  std::vector<unsigned> online, allowed;
  std::vector<CpuIdentityV1> cpus;
};
struct PlatformPolicyV1 { json rules; std::string id, sha; };
PlatformFactsV1 facts_from_json(const json&);
PlatformPolicyV1 policy_from_bytes(const std::string&, const std::string&);
KadPlatformResultV1 evaluate(const PlatformFactsV1&, const PlatformPolicyV1&, uint32_t);
json collect_linux(const std::string& role);
json parse_os_release(const std::string&);
std::string sha256(const std::string&);
std::string read_file(const std::string&, size_t limit=65535);
std::vector<unsigned> parse_cpu_set(const std::string&);
uint64_t parse_midr(const std::string&);
json result_json(int, const KadPlatformResultV1&);
}

namespace kad::platform {
const std::string& frozen_policy_bytes();
const PlatformPolicyV1& frozen_policy();
KadPlatformResultV1 compile_live(uint32_t role,uint32_t family,const std::string& tcid,
 const std::string& triple,bool toolchain_valid,bool lp64=true,bool little=true,bool target_valid=true);
}
