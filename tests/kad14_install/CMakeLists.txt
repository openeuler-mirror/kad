cmake_minimum_required(VERSION 3.20)
project(kad14_install_tests LANGUAGES CXX)
get_filename_component(KAD_TEST_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
add_subdirectory("${KAD_TEST_ROOT}/tools/generation" generation)

enable_testing()
include("${KAD_TEST_ROOT}/tests/kad14_generation/integration.cmake")
kad14_test_installation(install)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(nlohmann_json 3.11.2 CONFIG REQUIRED)
add_executable(kad14-bundle-unit bundle-unit.cc "${KAD_TEST_ROOT}/tools/install/crypto.cc")
target_link_libraries(kad14-bundle-unit PRIVATE kad_generation nlohmann_json::nlohmann_json OpenSSL::Crypto)
add_test(NAME kad14-bundle-unit COMMAND kad14-bundle-unit)
