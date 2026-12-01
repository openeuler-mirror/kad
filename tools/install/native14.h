/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
namespace kad::install {
struct Native14Options { std::string command,bundle,trust,state_root,rpm_db,from_bundle; std::vector<std::string> installed_bundles; bool all_combinations=false; };
// Install development packages into a separate RPM database.
nlohmann::json execute_native14(const Native14Options &);
}
