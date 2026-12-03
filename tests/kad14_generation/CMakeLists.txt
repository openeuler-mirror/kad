cmake_minimum_required(VERSION 3.20)
project(kad14_native_generation_tests LANGUAGES CXX)
get_filename_component(KAD_TEST_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
add_subdirectory("${KAD_TEST_ROOT}/tools/generation" generation)

enable_testing()
include("${KAD_TEST_ROOT}/tests/kad14_generation/integration.cmake")
kad14_test_installation(generation)
