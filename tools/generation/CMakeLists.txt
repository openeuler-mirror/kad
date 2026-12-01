# SPDX-License-Identifier: GPL-3.0-or-later
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(nlohmann_json 3.11.2 CONFIG REQUIRED)
find_package(Threads REQUIRED)
get_filename_component(KAD_GENERATION_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
add_library(kad_generation_verify STATIC "${KAD_GENERATION_ROOT}/core/snapshot/native14.cc")
target_compile_definitions(kad_generation_verify PRIVATE KAD_NATIVE14=1)
target_include_directories(kad_generation_verify PUBLIC "${KAD_GENERATION_ROOT}/include")
target_link_libraries(kad_generation_verify PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json)
target_compile_features(kad_generation_verify PRIVATE cxx_std_17)
target_compile_definitions(kad_generation_verify PRIVATE KAD_MANAGEMENT_VERIFY=1)
set_target_properties(kad_generation_verify PROPERTIES POSITION_INDEPENDENT_CODE ON CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN YES)
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
 message(FATAL_ERROR "Linux component verification requires GCC or Clang")
endif()
target_compile_options(kad_generation_verify PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/verify_namespace.h" -Wall -Wextra -Wpedantic -Werror)
add_library(kad_generation STATIC generation.cc)
target_link_libraries(kad_generation PUBLIC kad_generation_verify PRIVATE OpenSSL::Crypto Threads::Threads nlohmann_json::nlohmann_json)
target_compile_definitions(kad_generation PUBLIC KAD_NATIVE14=1)
target_link_libraries(kad_generation_verify PRIVATE ${CMAKE_DL_LIBS})
target_include_directories(kad_generation PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(kad_generation PUBLIC cxx_std_17)
set_target_properties(kad_generation PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
 target_compile_options(kad_generation PRIVATE -include "${CMAKE_CURRENT_SOURCE_DIR}/verify_namespace.h" -Wall -Wextra -Wpedantic -Werror)
endif()

add_executable(kad14-generation-cli EXCLUDE_FROM_ALL "${KAD_GENERATION_ROOT}/tests/kad14_generation/native-cli.cc")
target_link_libraries(kad14-generation-cli PRIVATE kad_generation)

add_library(kad14_install SHARED "${KAD_GENERATION_ROOT}/core/snapshot/native14.cc")
target_compile_definitions(kad14_install PRIVATE KAD_NATIVE14_INSTALL_LOADER=1)
target_include_directories(kad14_install PUBLIC "${KAD_GENERATION_ROOT}/include")
target_link_libraries(kad14_install PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json ${CMAKE_DL_LIBS})
target_compile_features(kad14_install PRIVATE cxx_std_17)
target_compile_options(kad14_install PRIVATE -Wall -Wextra -Wpedantic -Werror)
set_target_properties(kad14_install PROPERTIES OUTPUT_NAME kad14-install VERSION 1.0.0 SOVERSION 1 CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN YES)
# Keep template instantiations and private verification helpers out of the
# loader's dynamic ABI. Consumers resolve only these five install functions.
target_link_options(kad14_install PRIVATE "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/install.map")
set_property(TARGET kad14_install APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/install.map")
add_executable(kad14-install-probe EXCLUDE_FROM_ALL "${KAD_GENERATION_ROOT}/tests/kad14_install/probe.cc")
target_link_libraries(kad14-install-probe PRIVATE kad14_install)

add_executable(kadctl_native14 "${KAD_GENERATION_ROOT}/tools/kadctl.cpp" "${KAD_GENERATION_ROOT}/tools/management/native14.cc"
 "${KAD_GENERATION_ROOT}/tools/install/package.cc"
 "${KAD_GENERATION_ROOT}/tools/install/crypto.cc")
target_link_libraries(kadctl_native14 PRIVATE kad_generation nlohmann_json::nlohmann_json)
target_compile_options(kadctl_native14 PRIVATE -Wall -Wextra -Wpedantic -Werror)
set_target_properties(kadctl_native14 PROPERTIES OUTPUT_NAME kadctl)

set(KAD_SDK_BUNDLE_PREFIX "" CACHE PATH "Optional exact installation prefix for an existing SDK bundle")
add_executable(kadctl-bundle EXCLUDE_FROM_ALL
  "${KAD_GENERATION_ROOT}/tools/install/bundle-cli.cc"
  "${KAD_GENERATION_ROOT}/tools/install/native14.cc"
  "${KAD_GENERATION_ROOT}/tools/install/crypto.cc")
target_link_libraries(kadctl-bundle PRIVATE kad_generation nlohmann_json::nlohmann_json)
target_compile_definitions(kadctl-bundle PRIVATE KAD_SDK_BUNDLE_PREFIX="${KAD_SDK_BUNDLE_PREFIX}")
target_compile_options(kadctl-bundle PRIVATE -Wall -Wextra -Wpedantic -Werror)
