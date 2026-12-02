/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad/guard.h"
/* The native x86 build has no AArch64 target resource. */
extern "C" const KadGuardTextV1 *kad_guard_text_v1() { return nullptr; }
extern "C" const KadGuardTextCompatV1 *kad_guard_text_compat_v1() { return nullptr; }
