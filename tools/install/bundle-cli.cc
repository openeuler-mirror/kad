/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "native14.h"
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <unistd.h>

int main(int argc, char **argv) {
  try {
    if (argc < 2 || argc > 32)
      throw std::invalid_argument("expected install, uninstall or recover");
    kad::install::Native14Options request;
    request.command = argv[1];
    std::set<std::string> allowed{"--bundle", "--trust", "--state-root", "--rpm-db", "--diagnostics"};
    if (request.command == "install" || request.command == "recover")
      allowed.insert({"--from-bundle", "--installed-bundle"});
    if (request.command == "recover")
      allowed.insert({"--finish-install", "--finish-uninstall"});
    else if (request.command == "uninstall")
      allowed.insert("--all-combinations");
    else if (request.command != "install")
      throw std::invalid_argument("unknown bundle operation");
    std::map<std::string, std::string> options;
    for (int i = 2; i < argc; i += 2) {
      const std::string key = argv[i];
      if (!allowed.count(key) || i + 1 >= argc)
        throw std::invalid_argument("unknown or incomplete option");
      const std::string value = argv[i + 1];
      if (value.empty() || value.size() > 4096 || value.rfind("--", 0) == 0)
        throw std::invalid_argument("invalid option value");
      if (key == "--installed-bundle")
        request.installed_bundles.push_back(value);
      else if (!options.emplace(key, value).second)
        throw std::invalid_argument("duplicate option");
    }
    for (const auto *key : {"--bundle", "--trust", "--state-root", "--rpm-db"})
      if (!options.count(key))
        throw std::invalid_argument(std::string("missing ") + key);
    request.bundle = options.at("--bundle");
    request.trust = options.at("--trust");
    request.state_root = options.at("--state-root");
    request.rpm_db = options.at("--rpm-db");
    if (options.count("--from-bundle"))
      request.from_bundle = options.at("--from-bundle");
    if (request.command == "recover") {
      if (options.count("--finish-install") + options.count("--finish-uninstall") != 1)
        throw std::invalid_argument("select one recovery direction");
      const bool install = options.count("--finish-install");
      if (options.at(install ? "--finish-install" : "--finish-uninstall") != "yes")
        throw std::invalid_argument("recovery requires explicit yes");
      if (!install && (!request.from_bundle.empty() || !request.installed_bundles.empty()))
        throw std::invalid_argument("predecessor bundles apply only to installation");
      request.command = install ? "recover-install" : "recover-uninstall";
    }
    if (options.count("--all-combinations")) {
      if (options.at("--all-combinations") != "yes")
        throw std::invalid_argument("--all-combinations requires explicit yes");
      request.all_combinations = true;
    }
    if (options.count("--diagnostics") && options.at("--diagnostics") != "full")
      throw std::invalid_argument("--diagnostics requires full");
    auto result = kad::install::execute_native14(request);
    const bool success = result.value("success", false);
    result["command"] = argv[1];
    result["uid"] = getuid();
    if (success && !options.count("--diagnostics"))
      result.erase("commands");
    (success ? std::cout : std::cerr) << result.dump(2) << '\n';
    return success ? 0 : 1;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
