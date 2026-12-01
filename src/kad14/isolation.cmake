# SPDX-License-Identifier: GPL-3.0-or-later
# Native bootstrap GCC12 is allowed; old KAD product state is not.
foreach(name GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH
    CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH LD_PRELOAD LD_LIBRARY_PATH)
  if(DEFINED ENV{${name}} AND NOT "$ENV{${name}}" STREQUAL "")
    message(FATAL_ERROR "KAD14-ISOLATION: unset ${name} for this isolated build; configure dependencies explicitly")
  endif()
endforeach()
get_cmake_property(kad_cache_variables CACHE_VARIABLES)
foreach(name IN LISTS kad_cache_variables)
  if(name MATCHES "^KAD_(TOOLCHAIN|REFERENCE|SHARED|GNU|OE|SESSION|BUILD_REFERENCE|TEST_QUALIFICATION)")
    message(FATAL_ERROR "KAD14-ISOLATION: legacy cache argument ${name} is not a KAD14 input; use a clean build directory")
  endif()
endforeach()
