/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace kad::install {
/* A successful RPM transaction records PAYLOAD_INSTALLED. A prepared
 * generation has epoch=0 until activation. */
using Json = nlohmann::json;
struct Options {
  std::string command, bundle, trust, profile, compiler_set = "both";
  std::string plugins = "all", state, rpm_root;
  std::string toolchains = "retain"; // Explicit remove is uninstall-only.
  bool purge = false; // Otherwise preserve configuration, trust and history.
  std::string generation; // Owner lookup only; never an authorization bit.
};
Json execute(const Options &);
Json last_command_evidence();
Json last_payload_verification_evidence();
std::string openpgp_primary_fingerprint(const std::string &armored);
std::string sha256(const std::string &);
std::vector<std::string> split_lines(const std::string &);
}
