/* SPDX-License-Identifier: GPL-3.0-or-later  */
#ifndef GCC_KAD_PRODUCT_ABI_H
#define GCC_KAD_PRODUCT_ABI_H
/* Preserve caller macros while declaring native fields with matching names.  */
#pragma push_macro ("align_jumps")
#pragma push_macro ("align_labels")
#pragma push_macro ("align_loops")
#undef align_jumps
#undef align_labels
#undef align_loops
#include "../../../adapters/oe/product-api-v1.h"
#include "../../../adapters/oe/product-bridge-v7.h"
#include "../../../adapters/oe/product-bolt-api-v1.h"
#pragma pop_macro ("align_loops")
#pragma pop_macro ("align_labels")
#pragma pop_macro ("align_jumps")
#endif
