/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <nlohmann/json.hpp>
#include <string>
namespace kad::install {
struct PackageOptions {
  std::string command, source, generation;
  std::string state_root = "/var/lib/kad", trust_directory = "/etc/pki/kad";
  std::string payload_root = "/usr/lib64/kad";
  std::string config_root = "/etc";
};
// Standard RPM hooks manage only KAD's retained generations. RPM owns and
// removes the product payload; this path never invokes rpm or edits GCC.
nlohmann::json execute_package(const PackageOptions &);
}
