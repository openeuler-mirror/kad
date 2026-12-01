/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef KAD_OE_PRODUCT_BRIDGE_V12_H
#define KAD_OE_PRODUCT_BRIDGE_V12_H
#include "product-bridge-v8.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Native execution capabilities. Their order and source IDs are stable;
 * neither this vocabulary nor its capacity specifies a selected policy. */
enum KadOeOptionV12 {
 KAD_ALIGN_FUNCTIONS_V12, KAD_FUNCTION_SECTIONS_V12, KAD_DATA_SECTIONS_V12,
 KAD_EARLY_INLINING_V12, KAD_MAX_INLINE_AUTO_V12, KAD_INLINE_UNIT_GROWTH_V12,
 KAD_PRESERVE_VECT_IDIOMS_V12, KAD_LIM_AFTER_JAM_V12,
 KAD_LOOP_INVARIANT_SPLIT_V12, KAD_IPA_ARRAY_LOAD_INLINE_V12,
 KAD_COMPONENT_TYPE_FLOW_V12, KAD_UNSAFE_DYNAMIC_CAST_CACHE_V12,
 KAD_INLINE_MEMCMP_V12, KAD_CONSTANT_BYTE_RANGE_V12,
 KAD_IMMUTABLE_LOOP_SPECIALIZATION_V12, KAD_IPA_VALUE_SPECIALIZATION_V12,
 KAD_STATIC_BYTE_CFG_V12, KAD_BITSET_STORE_COALESCING_V12,
 KAD_PHIPROP_DISJOINT_STORES_V12, KAD_BIT_SCAN_LOOP_IDIOM_V12,
 KAD_MUL_WIDEN128_V12, KAD_DEBRUIJN_CLZ_V12,
 KAD_REPLACEMENT_INDEX_PREFETCH_V12, KAD_OPTIONS_V12
};
enum KadOeSourceActionV12 {
 KAD_COMPARISONS_ACTION_V12 = 1u,
 KAD_REGISTER_RENAMING_ACTION_V12 = 1u << 1,
 KAD_GIMPLE_IFCVT_ACTION_V12 = 1u << 2,
 KAD_LTO_ACTION_V12 = 1u << 16,
 KAD_NATIVE_LINK_ACTION_V12 = 1u << 17
};
/* Preserve IDs used by existing controlled object records. */
static inline uint32_t kad_oe_option_action_v12(unsigned option) {
 if (option >= KAD_OPTIONS_V12) return 0;
 return 1u << (option < 5 ? option + 3 : option < 12 ? option + 4 : option + 6);
}
static inline uint32_t kad_oe_option_capabilities_v12(void) {
 uint32_t result=0;
 unsigned i;
 for (i=0;i<KAD_OPTIONS_V12;++i) result|=kad_oe_option_action_v12(i);
 return result;
}
static inline uint32_t kad_oe_source_capabilities_v12(void) {
 return kad_oe_option_capabilities_v12() | KAD_COMPARISONS_ACTION_V12
   | KAD_REGISTER_RENAMING_ACTION_V12 | KAD_GIMPLE_IFCVT_ACTION_V12
   | KAD_LTO_ACTION_V12;
}
/* Only native legal scalar forms may be applied. Composite alignment strings
 * remain native facts and are restored verbatim, never synthesized here. */
static inline int kad_oe_option_value_valid_v12(unsigned option, int32_t value) {
 if (option >= KAD_OPTIONS_V12) return 0;
 if (option == KAD_ALIGN_FUNCTIONS_V12) return value >= 0 && value <= 65536;
 if (option == KAD_EARLY_INLINING_V12 || option == KAD_MAX_INLINE_AUTO_V12
     || option == KAD_INLINE_UNIT_GROWTH_V12) return value >= 0;
 return value == 0 || value == 1;
}
typedef struct KadOeFrontendRequestV12 {
 uint32_t size, abi_version;
 KadOeFrontendRequestV8 original;
 KadOeNativeOptionV8 options[KAD_OPTIONS_V12];
} KadOeFrontendRequestV12;
typedef struct KadOeLinkDefaultsV12 {
 uint32_t selected;
 int32_t options[KAD_OPTIONS_V8];
 char alignment[3][16];
} KadOeLinkDefaultsV12;
typedef struct KadOeFrontendResponseV12 {
 uint32_t size, abi_version, selected, main_obligation;
 const KadGuardTextV1 *guard;
 KadOeLtoOriginV4 origin;
 int32_t comparisons_value, renaming_value, gimple_ifcvt_value;
 /* Unselected entries are zero. Selected values belong to this response and
  * are retained unchanged through function filtering and native LTO. */
 int32_t options[KAD_OPTIONS_V12];
 KadOeLinkDefaultsV12 native_link;
} KadOeFrontendResponseV12;
typedef int32_t (*KadOeFrontendV12)(const KadOeFrontendRequestV12*, KadOeFrontendResponseV12*);
int32_t kad_oe_frontend_v12(const KadOeFrontendRequestV12*, KadOeFrontendResponseV12*);
static inline int kad_oe_frontend_values_valid_v12(const KadOeFrontendResponseV12 *r) {
 unsigned i;
 if (r->selected & ~(kad_oe_source_capabilities_v12() | KAD_NATIVE_LINK_ACTION_V12)) return 0;
 if (r->comparisons_value < 0 || r->comparisons_value > 1
     || (!(r->selected & KAD_COMPARISONS_ACTION_V12) && r->comparisons_value)
     || r->renaming_value < 0 || r->renaming_value > 2
     || (!(r->selected & KAD_REGISTER_RENAMING_ACTION_V12) && r->renaming_value)
     || r->gimple_ifcvt_value < 0 || r->gimple_ifcvt_value > 1
     || (!(r->selected & KAD_GIMPLE_IFCVT_ACTION_V12) && r->gimple_ifcvt_value)) return 0;
 for (i=0;i<KAD_OPTIONS_V12;++i)
   if ((r->selected & kad_oe_option_action_v12(i))
       ? !kad_oe_option_value_valid_v12(i,r->options[i]) : r->options[i] != 0) return 0;
 if (r->native_link.selected & ~((1u << KAD_OPTIONS_V8)-2u)) return 0;
 if (!(r->selected & KAD_NATIVE_LINK_ACTION_V12) && r->native_link.selected) return 0;
 for (i=0;i<KAD_OPTIONS_V8;++i) {
   int selected=(r->native_link.selected & (1u << i)) != 0;
   if (r->native_link.options[i] < 0 || r->native_link.options[i] > 1
       || (!selected && r->native_link.options[i])) return 0;
   if (i >= KAD_JUMPS_V8) {
     const char *text=r->native_link.alignment[i-KAD_JUMPS_V8];
     unsigned j,fields=1,digits=0,value=0;
     for (j=0;j<16 && text[j];++j) {
       if (!selected) return 0;
       if (text[j] >= '0' && text[j] <= '9') {
	 value=value*10u+(unsigned)(text[j]-'0');++digits;
	 if (value>65536) return 0;
       } else if (text[j]==':' && digits && fields<4) {
	 ++fields;digits=0;value=0;
       } else return 0;
     }
     if (j==16 || (selected && !digits)) return 0;
   }
 }
 return 1;
}
typedef struct KadOeFunctionRequestV12 {
 uint32_t size, abi_version, optimization, size_mode;
 KadOeNativeOptionV8 options[KAD_OPTIONS_V12];
} KadOeFunctionRequestV12;
typedef KadOeFunctionResponseV6 KadOeFunctionResponseV12;
typedef int32_t (*KadOeFunctionV12)(const KadOeFunctionRequestV12*, KadOeFunctionResponseV12*);
int32_t kad_oe_function_v12(const KadOeFunctionRequestV12*, KadOeFunctionResponseV12*);
typedef KadOeLtoRequestV4 KadOeLtoRequestV12;
typedef struct KadOeLtoResponseV12 {
 uint32_t size, abi_version, selected, main_obligation;
 const KadGuardTextV1 *guard;
 KadOeLtoOriginV4 origin;
 uint32_t partition, reserved; /* KadOePartitionV5; DEFAULT means no change. */
} KadOeLtoResponseV12;
typedef int32_t (*KadOeLtoV12)(const KadOeLtoRequestV12*, KadOeLtoResponseV12*);
int32_t kad_oe_lto_v12(const KadOeLtoRequestV12*, KadOeLtoResponseV12*);
typedef struct KadOeDriverRequestV12 {
 uint32_t size, abi_version;
 KadOeDriverRequestV8 original;
 char march[128], mcpu[128];
} KadOeDriverRequestV12;
typedef struct KadOeDriverResponseV12 {
 uint32_t size, abi_version;
 const void *context_bytes;
 uint32_t context_size, offer_native_link;
 char lto_argument[16]; /* Empty means no change; native value, not argv. */
 uint32_t partition, reserved;
} KadOeDriverResponseV12;
typedef int32_t (*KadOeDriverV12)(const KadOeDriverRequestV12*, KadOeDriverResponseV12*);
int32_t kad_oe_driver_v12(const KadOeDriverRequestV12*, KadOeDriverResponseV12*);
#ifdef __cplusplus
}
#endif
#endif
