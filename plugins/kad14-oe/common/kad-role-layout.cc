// SPDX-License-Identifier: GPL-3.0-or-later
#include "config.h"
#include "system.h"
#include "coretypes.h"
#include "tm.h"
#include "flags.h"
#include "opts.h"
#include "bversion.h"
#include "oe-compiler-extension.h"
#include "oe-extension-layout.h"

extern "C" const oe_extension_layout KAD_ROLE_LAYOUT
  __attribute__ ((section (".kad_oe_layout"))) = OE_EXTENSION_LAYOUT (KAD_ROLE_TYPE);
