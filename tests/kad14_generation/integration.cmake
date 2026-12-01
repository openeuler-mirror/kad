# SPDX-License-Identifier: GPL-3.0-or-later
find_package(Python3 REQUIRED COMPONENTS Interpreter)
function(kad14_test_installation mode)
  set(test_dir "${KAD_TEST_ROOT}/tests/kad14_generation")
  add_library(kad14_fixture_core SHARED "${test_dir}/fixture-core.cc")
  target_include_directories(kad14_fixture_core PRIVATE "${KAD_TEST_ROOT}/include")
  target_compile_features(kad14_fixture_core PRIVATE cxx_std_17)
  add_custom_target(kad14_integration_tools ALL
    DEPENDS kad14-generation-cli kad14-install-probe kadctl_native14 kad14_fixture_core)
  add_test(NAME kad14_${mode}_signed
    COMMAND "${Python3_EXECUTABLE}" "${test_dir}/integration.py" "${mode}"
    --manager "$<TARGET_FILE:kad14-generation-cli>" --cli "$<TARGET_FILE:kadctl_native14>"
    --probe "$<TARGET_FILE:kad14-install-probe>" --loader "$<TARGET_FILE:kad14_install>"
    --core "$<TARGET_FILE:kad14_fixture_core>")
  set_tests_properties(kad14_${mode}_signed PROPERTIES SKIP_RETURN_CODE 77)
  if(mode STREQUAL "install")
    add_test(NAME kad14_probe_rejects_malformed_id
      COMMAND kad14-install-probe / invalid)
    set_tests_properties(kad14_probe_rejects_malformed_id PROPERTIES WILL_FAIL TRUE)
  else()
    add_test(NAME kad14_cli_rejects_unknown_option
      COMMAND kadctl_native14 package current --unknown value)
    set_tests_properties(kad14_cli_rejects_unknown_option PROPERTIES WILL_FAIL TRUE)
  endif()
endfunction()
