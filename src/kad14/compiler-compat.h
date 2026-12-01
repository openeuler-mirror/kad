/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "kad14/compatibility.h"
#include <string>
namespace kad14 {
bool compiler_attached(unsigned family,unsigned phase) noexcept;
bool attach_live_oe(unsigned phase) noexcept;
bool compatible_oe_driver(const std::string& path) noexcept;
}
