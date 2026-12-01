# SPDX-License-Identifier: GPL-3.0-or-later
# Compile and target-runtime projections consume the same checked-in bytes.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_LIST_DIR}/policy.json")
file(READ "${CMAKE_CURRENT_LIST_DIR}/policy.json" KAD14_POLICY_JSON)
file(SHA256 "${CMAKE_CURRENT_LIST_DIR}/policy.json" KAD14_POLICY_SHA)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/generated/kad14-policy-config.h"
  "#pragma once\n#define KAD14_POLICY_SHA \"${KAD14_POLICY_SHA}\"\nstatic const char kad14_policy_json[] = R\"KADPOL(${KAD14_POLICY_JSON})KADPOL\";\n")
include_directories("${CMAKE_CURRENT_BINARY_DIR}/generated")
