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
#include <stdint.h>
#include "kad-guard-abi.h"
#ifdef __cplusplus
extern "C"
{
#endif
  /* Compiler-facing subset of the component ABI.  Existing type layouts,
   * numeric values and called symbols remain unchanged.  */

  /* Size/version checked C records for effective frontend facts.
   * Input pointers are borrowed for a call; returned guard has loaded-image
   * lifetime.  No GCC nodes, C++ objects, ownership, or exceptions cross this
   * boundary.  */
  enum KadOeFeatureV3
  {
    KAD_OE_PGO_V3 = 1u,
    KAD_OE_CFGO_V3 = 2u,
    KAD_OE_CS_V3 = 4u,
    KAD_OE_AFDO_V3 = 8u,
    KAD_OE_BOLT_V3 = 16u,
    KAD_OE_BRANCH_USE_V3 = 32u
  };
  enum KadOeOriginV3
  {
    KAD_OE_DEFAULT_V3,
    KAD_OE_EXPLICIT_V3,
    KAD_OE_BUNDLE_V3,
    KAD_OE_AUTO_V3
  };
  typedef struct KadOeFrontendRequestV3
  {
    uint32_t size, abi_version, language,
	optimization; /* C=0, C++=1, other=2, Fortran=3.  */
    uint32_t size_mode, automatic_off, output_allows_auto, native_lp64_le;
    uint32_t generate, use, prepare, standalone_arcs_or_values;
    uint32_t coverage, unknown_profiling, lto, reserved;
    int32_t comparisons_value, renaming_value;
    uint32_t comparisons_origin, renaming_origin;
  } KadOeFrontendRequestV3;

  /* LTO records carry provenance.  Input strings are borrowed during a call;
   * returned strings and guard live as long as the loaded component image.  */
  enum KadOeLtoRestrictionV4
  {
    KAD_OE_LTO_NO_COMPARISONS_V4 = 1u,
    /* Preserve the producer's native partition constraints.  The component
     * interprets the original context; a consumer never overrides an explicit
     * final-link partition option or reconstructs old native option values.  */
    KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4 = 2u,
    KAD_OE_LTO_NO_GIMPLE_IFCVT_V4 = 4u
  };
  typedef struct KadOeLtoOriginV4
  {
    const char *tcid, *combination, *recipe;
    uint32_t scenarios, prepare, generate, use, actions, restrictions,
	main_obligation;
  } KadOeLtoOriginV4;
  enum KadOeLtoOperationV4
  {
    KAD_OE_LTO_PRODUCE_V4,
    KAD_OE_LTO_CONSUME_V4
  };
  typedef struct KadOeLtoRequestV4
  {
    uint32_t size, abi_version, operation, reserved;
    KadOeFrontendRequestV3 frontend;
    /* Required when consuming a controlled input. */
    KadOeLtoOriginV4 origin;
  } KadOeLtoRequestV4;

  enum KadOeOutputV5
  {
    KAD_OUTPUT_EXEC_V5,
    KAD_OUTPUT_OBJECT_V5,
    KAD_OUTPUT_SHARED_V5,
    KAD_OUTPUT_RELOC_V5,
    KAD_OUTPUT_ASSEMBLY_V5,
    KAD_OUTPUT_PREPROCESS_V5,
    KAD_OUTPUT_SYNTAX_V5,
    KAD_OUTPUT_UNKNOWN_V5
  };
  enum KadOePartitionV5
  {
    KAD_PARTITION_DEFAULT_V5,
    KAD_PARTITION_ONE_V5,
    KAD_PARTITION_BALANCED_V5,
    KAD_PARTITION_NONE_V5,
    KAD_PARTITION_OTHER_V5,
    /* Append only: OTHER remains 4 for existing invocation records.  */
    KAD_PARTITION_1TO1_V5 = 5,
    KAD_PARTITION_MAX_V5 = 6
  };
  /* Native decoded options. For LTO and fat objects, -1 means unspecified,
 * 0 means disabled or slim, and 1 means enabled or fat. The language mask
 * uses C=1, C++=2, other=4 and Fortran=8. A link-only invocation has no
 * source files. Preserve the driver's original LTO and partition spelling. */
  typedef struct KadOeDriverRequestV5
  {
    uint32_t size, abi_version, language_mask,
	optimization; /* C=1, C++=2, other=4, Fortran=8.  */
    uint32_t size_mode, output_kind, automatic_off, native_lp64_le;
    uint32_t prepare, generate, use, standalone_arcs_or_values;
    uint32_t coverage, unknown_profiling, plugin_supported,
	no_use_linker_plugin;
    int32_t lto_intent, fat_lto_intent;
    uint32_t partition, pic_mode, pie_mode, reserved;
  } KadOeDriverRequestV5;
  /* Validate the live inherited invocation in a nested native driver.  */
  typedef int32_t (*KadOeContextCheckV5) (int32_t);
  int32_t kad_oe_context_check_v5 (int32_t);

  /* Frontend facts include option origins and an optional invocation FD.
   * context_fd is -1 for a direct frontend, or the inherited invocation FD.
   * Native LTO options carry the resulting per-function optimization state;
   * this interface never reconstructs old object options.  */
  typedef struct KadOeFrontendRequestV6
  {
    uint32_t size, abi_version;
    int32_t context_fd;
    uint32_t frontend_phase, reserved;
    KadOeFrontendRequestV3 frontend;
    int32_t gimple_ifcvt_value;
    uint32_t gimple_ifcvt_origin;
  } KadOeFrontendRequestV6;
  /* Process-local filter after a successful frontend selection.  It retains
   * only an already approved action; it grants no new TU action or main state.
   * Native explicit/bundle values are never overwritten by the caller.  */
  typedef struct KadOeFunctionRequestV6
  {
    uint32_t size, abi_version, optimization, size_mode;
    int32_t gimple_ifcvt_value;
    uint32_t gimple_ifcvt_origin;
  } KadOeFunctionRequestV6;
  typedef struct KadOeFunctionResponseV6
  {
    uint32_t size, abi_version, retained_actions;
  } KadOeFunctionResponseV6;
  typedef int32_t (*KadOeFunctionV6) (const KadOeFunctionRequestV6 *,
				      KadOeFunctionResponseV6 *);
  int32_t kad_oe_function_v6 (const KadOeFunctionRequestV6 *,
			      KadOeFunctionResponseV6 *);

  enum KadOeActionV7
  {
    KAD_OE_AUTOMATIC_BOLT_V7 = 1u << 17
  };
  /* Zero-initialize each request. Use KadOeOriginV3 for option origins.
 * Set function_allows_change only when the frontend supports function-option
 * restrictions and native metadata emission. The final-emission callback
 * filters actions selected for this translation unit. function_v6 supports
 * only the C++ if-conversion action. */
  typedef struct KadOeNativeOptionV7
  {
    int32_t value;
    uint32_t origin, function_allows_change;
  } KadOeNativeOptionV7;
  typedef struct KadOeFrontendRequestV7
  {
    uint32_t size, abi_version;
    int32_t context_fd;
    uint32_t frontend_phase, reserved;
    KadOeFrontendRequestV3 frontend;
    int32_t gimple_ifcvt_value;
    uint32_t gimple_ifcvt_origin;
    uint32_t
	native_lto; /* Original native intent; either LTO fact blocks BOLT.  */
    KadOeNativeOptionV7 auto_bolt, function_sections;
    KadOeNativeOptionV7 align_jumps, align_labels, align_loops, ipa_ra;
  } KadOeFrontendRequestV7;
  /* At final emission, retain an existing translation-unit action only when
 * native profile data was consumed and its other conditions still hold.
 * The callback leaves options and main_obligation unchanged. */
  typedef struct KadOeBoltFunctionRequestV7
  {
    uint32_t size, abi_version, optimization, size_mode;
    uint32_t native_lto, metadata_available;
    KadOeNativeOptionV7 function_sections, align_jumps, align_labels,
	align_loops, ipa_ra;
  } KadOeBoltFunctionRequestV7;
  typedef struct KadOeBoltFunctionResponseV7
  {
    uint32_t size, abi_version, retained_actions;
  } KadOeBoltFunctionResponseV7;
  typedef int32_t (*KadOeBoltFunctionV7) (const KadOeBoltFunctionRequestV7 *,
					  KadOeBoltFunctionResponseV7 *);
  int32_t kad_oe_bolt_function_v7 (const KadOeBoltFunctionRequestV7 *,
				   KadOeBoltFunctionResponseV7 *);

  /* Native invocation and source facts; callers supply no qualification.  */
  enum KadOePhaseV8
  {
    KAD_COMPILE_V8,
    KAD_COMPILE_LINK_V8,
    KAD_LINK_V8
  };
  enum KadOeOptionV8
  {
    KAD_BOLT_V8,
    KAD_SECTIONS_V8,
    KAD_IPA_RA_V8,
    KAD_JUMPS_V8,
    KAD_LABELS_V8,
    KAD_LOOPS_V8,
    KAD_OPTIONS_V8
  };
  typedef struct KadOeNativeOptionV8
  {
    int32_t value;
    uint32_t origin, allows;
  } KadOeNativeOptionV8;
  typedef struct KadOeDriverRequestV8
  {
    uint32_t size, abi_version, phase, native_constraints, native_bolt_custom,
	optimization_explicit;
    KadOeDriverRequestV5 original;
    KadOeNativeOptionV8 options[KAD_OPTIONS_V8];
  } KadOeDriverRequestV8;
  typedef struct KadOeFrontendRequestV8
  {
    uint32_t size, abi_version, native_bolt_custom, reserved;
    KadOeFrontendRequestV6 frontend;
    uint32_t native_lto;
    KadOeNativeOptionV8 options[KAD_OPTIONS_V8];
  } KadOeFrontendRequestV8;

  /* The frontend records this input's visible entry in unsigned metadata.
 * Read the selected object or archive member at the linker's supplied offset. */
  typedef struct KadOeBoltOriginV8
  {
    uint32_t magic, size, abi_version, actions, main_obligation,
	visible_main; /* 0:none, 1:inserted strong, 2:inserted weak.  */
    uint32_t language, optimization, size_mode, native_lto, native_lp64_le;
    uint32_t prepare, generate, use, standalone, coverage, unknown,
	automatic_off;
    uint32_t scope_count,
	scope_bytes; /* trailing NUL names, then next record.  */
    KadOeNativeOptionV8 options[KAD_OPTIONS_V8];
    char tcid[65], combination[65], recipe[65];
  } KadOeBoltOriginV8;
  typedef int32_t (*KadOeBoltOriginFnV8) (uint32_t, KadOeBoltOriginV8 *);
  int32_t kad_oe_bolt_origin_v8 (uint32_t, KadOeBoltOriginV8 *);

  enum KadOeLinkOperationV8
  {
    KAD_LINK_BEGIN_V8,
    KAD_LINK_INPUT_V8,
    KAD_LINK_FINISH_V8,
    KAD_LINK_VERIFY_V8
  };
  typedef struct KadOeBoltLinkRequestV8
  {
    uint32_t size, abi_version, operation, linker_output, observed_lto;
    int32_t context_fd, object_fd;
    int64_t object_offset, object_size, section_offset, section_size;
    const void *plugin_entry;
    uint64_t nonzero_records;
    const char *original_output, *rewritten_output;
  } KadOeBoltLinkRequestV8;
  typedef struct KadOeBoltLinkResponseV8
  {
    uint32_t size, abi_version, accepted, execute_provider;
    /* Borrowed child cwd; original and rewritten output paths are absolute.  */
    int32_t provider_fd, working_directory_fd;
    const char *approved_names; /* borrowed until next consumer call.  */
    uint32_t approved_bytes, reserved;
  } KadOeBoltLinkResponseV8;
  typedef int32_t (*KadOeBoltLinkV8) (const KadOeBoltLinkRequestV8 *,
				      KadOeBoltLinkResponseV8 *);
  int32_t kad_oe_bolt_link_v8 (const KadOeBoltLinkRequestV8 *,
			       KadOeBoltLinkResponseV8 *);

  /* Native execution capabilities.  Their order and source IDs are stable;
   * neither this vocabulary nor its capacity specifies a selected policy.  */
  enum KadOeOptionV12
  {
    KAD_ALIGN_FUNCTIONS_V12,
    KAD_FUNCTION_SECTIONS_V12,
    KAD_DATA_SECTIONS_V12,
    KAD_EARLY_INLINING_V12,
    KAD_MAX_INLINE_AUTO_V12,
    KAD_INLINE_UNIT_GROWTH_V12,
    KAD_PRESERVE_VECT_IDIOMS_V12,
    KAD_LIM_AFTER_JAM_V12,
    KAD_LOOP_INVARIANT_SPLIT_V12,
    KAD_IPA_ARRAY_LOAD_INLINE_V12,
    KAD_COMPONENT_TYPE_FLOW_V12,
    KAD_UNSAFE_DYNAMIC_CAST_CACHE_V12,
    KAD_INLINE_MEMCMP_V12,
    KAD_CONSTANT_BYTE_RANGE_V12,
    KAD_IMMUTABLE_LOOP_SPECIALIZATION_V12,
    KAD_IPA_VALUE_SPECIALIZATION_V12,
    KAD_STATIC_BYTE_CFG_V12,
    KAD_BITSET_STORE_COALESCING_V12,
    KAD_PHIPROP_DISJOINT_STORES_V12,
    KAD_BIT_SCAN_LOOP_IDIOM_V12,
    KAD_MUL_WIDEN128_V12,
    KAD_DEBRUIJN_CLZ_V12,
    KAD_REPLACEMENT_INDEX_PREFETCH_V12,
    KAD_OPTIONS_V12
  };
  enum KadOeSourceActionV12
  {
    KAD_COMPARISONS_ACTION_V12 = 1u,
    KAD_REGISTER_RENAMING_ACTION_V12 = 1u << 1,
    KAD_GIMPLE_IFCVT_ACTION_V12 = 1u << 2,
    KAD_LTO_ACTION_V12 = 1u << 16,
    KAD_NATIVE_LINK_ACTION_V12 = 1u << 17
  };
  /* Preserve IDs used by existing controlled object records.  */
  static inline uint32_t
  kad_oe_option_action_v12 (unsigned option)
  {
    if (option >= KAD_OPTIONS_V12)
      return 0;
    return 1u << (option < 5	? option + 3
		  : option < 12 ? option + 4
				: option + 6);
  }
  static inline uint32_t
  kad_oe_option_capabilities_v12 (void)
  {
    uint32_t result = 0;
    unsigned i;
    for (i = 0; i < KAD_OPTIONS_V12; ++i)
      result |= kad_oe_option_action_v12 (i);
    return result;
  }
  static inline uint32_t
  kad_oe_source_capabilities_v12 (void)
  {
    return kad_oe_option_capabilities_v12 () | KAD_COMPARISONS_ACTION_V12
	   | KAD_REGISTER_RENAMING_ACTION_V12 | KAD_GIMPLE_IFCVT_ACTION_V12
	   | KAD_LTO_ACTION_V12;
  }
  /* Only native legal scalar forms may be applied.  Composite alignment strings
   * remain native facts and are restored verbatim, never synthesized here.  */
  static inline int
  kad_oe_option_value_valid_v12 (unsigned option, int32_t value)
  {
    if (option >= KAD_OPTIONS_V12)
      return 0;
    if (option == KAD_ALIGN_FUNCTIONS_V12)
      return value >= 0 && value <= 65536;
    if (option == KAD_EARLY_INLINING_V12 || option == KAD_MAX_INLINE_AUTO_V12
	|| option == KAD_INLINE_UNIT_GROWTH_V12)
      return value >= 0;
    return value == 0 || value == 1;
  }
  typedef struct KadOeFrontendRequestV12
  {
    uint32_t size, abi_version;
    KadOeFrontendRequestV8 original;
    KadOeNativeOptionV8 options[KAD_OPTIONS_V12];
  } KadOeFrontendRequestV12;
  typedef struct KadOeLinkDefaultsV12
  {
    uint32_t selected;
    int32_t options[KAD_OPTIONS_V8];
    char alignment[3][16];
  } KadOeLinkDefaultsV12;
  typedef struct KadOeFrontendResponseV12
  {
    uint32_t size, abi_version, selected, main_obligation;
    const KadGuardTextV1 *guard;
    KadOeLtoOriginV4 origin;
    int32_t comparisons_value, renaming_value, gimple_ifcvt_value;
    /* Unselected entries are zero.  Selected values belong to this response and
     * are retained unchanged through function filtering and native LTO.  */
    int32_t options[KAD_OPTIONS_V12];
    KadOeLinkDefaultsV12 native_link;
  } KadOeFrontendResponseV12;
  typedef int32_t (*KadOeFrontendV12) (const KadOeFrontendRequestV12 *,
				       KadOeFrontendResponseV12 *);
  int32_t kad_oe_frontend_v12 (const KadOeFrontendRequestV12 *,
			       KadOeFrontendResponseV12 *);
  static inline int
  kad_oe_frontend_values_valid_v12 (const KadOeFrontendResponseV12 *r)
  {
    unsigned i;
    if (r->selected
	& ~(kad_oe_source_capabilities_v12 () | KAD_NATIVE_LINK_ACTION_V12))
      return 0;
    if (r->comparisons_value < 0 || r->comparisons_value > 1
	|| (!(r->selected & KAD_COMPARISONS_ACTION_V12) && r->comparisons_value)
	|| r->renaming_value < 0 || r->renaming_value > 2
	|| (!(r->selected & KAD_REGISTER_RENAMING_ACTION_V12)
	    && r->renaming_value)
	|| r->gimple_ifcvt_value < 0 || r->gimple_ifcvt_value > 1
	|| (!(r->selected & KAD_GIMPLE_IFCVT_ACTION_V12)
	    && r->gimple_ifcvt_value))
      return 0;
    for (i = 0; i < KAD_OPTIONS_V12; ++i)
      if ((r->selected & kad_oe_option_action_v12 (i))
	      ? !kad_oe_option_value_valid_v12 (i, r->options[i])
	      : r->options[i] != 0)
	return 0;
    if (r->native_link.selected & ~((1u << KAD_OPTIONS_V8) - 2u))
      return 0;
    if (!(r->selected & KAD_NATIVE_LINK_ACTION_V12) && r->native_link.selected)
      return 0;
    for (i = 0; i < KAD_OPTIONS_V8; ++i)
      {
	int selected = (r->native_link.selected & (1u << i)) != 0;
	if (r->native_link.options[i] < 0 || r->native_link.options[i] > 1
	    || (!selected && r->native_link.options[i]))
	  return 0;
	if (i >= KAD_JUMPS_V8)
	  {
	    const char *text = r->native_link.alignment[i - KAD_JUMPS_V8];
	    unsigned j, fields = 1, digits = 0, value = 0;
	    for (j = 0; j < 16 && text[j]; ++j)
	      {
		if (!selected)
		  return 0;
		if (text[j] >= '0' && text[j] <= '9')
		  {
		    value = value * 10u + (unsigned)(text[j] - '0');
		    ++digits;
		    if (value > 65536)
		      return 0;
		  }
		else if (text[j] == ':' && digits && fields < 4)
		  {
		    ++fields;
		    digits = 0;
		    value = 0;
		  }
		else
		  return 0;
	      }
	    if (j == 16 || (selected && !digits))
	      return 0;
	  }
      }
    return 1;
  }
  typedef struct KadOeFunctionRequestV12
  {
    uint32_t size, abi_version, optimization, size_mode;
    KadOeNativeOptionV8 options[KAD_OPTIONS_V12];
  } KadOeFunctionRequestV12;
  typedef KadOeFunctionResponseV6 KadOeFunctionResponseV12;
  typedef int32_t (*KadOeFunctionV12) (const KadOeFunctionRequestV12 *,
				       KadOeFunctionResponseV12 *);
  int32_t kad_oe_function_v12 (const KadOeFunctionRequestV12 *,
			       KadOeFunctionResponseV12 *);
  typedef KadOeLtoRequestV4 KadOeLtoRequestV12;
  typedef struct KadOeLtoResponseV12
  {
    uint32_t size, abi_version, selected, main_obligation;
    const KadGuardTextV1 *guard;
    KadOeLtoOriginV4 origin;
    uint32_t partition,
	reserved; /* KadOePartitionV5; DEFAULT means no change.  */
  } KadOeLtoResponseV12;
  typedef int32_t (*KadOeLtoV12) (const KadOeLtoRequestV12 *,
				  KadOeLtoResponseV12 *);
  int32_t kad_oe_lto_v12 (const KadOeLtoRequestV12 *, KadOeLtoResponseV12 *);
  typedef struct KadOeDriverRequestV12
  {
    uint32_t size, abi_version;
    KadOeDriverRequestV8 original;
    char march[128], mcpu[128];
  } KadOeDriverRequestV12;
  typedef struct KadOeDriverResponseV12
  {
    uint32_t size, abi_version;
    const void *context_bytes;
    uint32_t context_size, offer_native_link;
    char lto_argument[16]; /* Empty means no change; native value, not argv.  */
    uint32_t partition, reserved;
  } KadOeDriverResponseV12;
  typedef int32_t (*KadOeDriverV12) (const KadOeDriverRequestV12 *,
				     KadOeDriverResponseV12 *);
  int32_t kad_oe_driver_v12 (const KadOeDriverRequestV12 *,
			     KadOeDriverResponseV12 *);

/* The C ABI uses native option keys, types and capability records. Input
 * pointers are borrowed until return, response pointers until the next call.
 * Observe the published list limits. Use the interface's fixed-width types. */
#define KAD_OE_API_V1 1u
#define KAD_OE_SCALARS_MAX_V1 4096u
#define KAD_OE_ACTIONS_MAX_V1 64u
#define KAD_OE_KEY_BYTES_V1 128u
#define KAD_OE_GENERIC_NATIVE_V1 (1u << 29)
/* Optional Core input query. An older Core without this symbol uses both
   catalogues. The typed V12 records accompany every applicable call. */
#define KAD_OE_FRONTEND_SCALARS_V1 1u
#define KAD_OE_DRIVER_SCALARS_V1 2u
typedef uint32_t (*KadOeNativeInputsV1)(void);
uint32_t kad_oe_native_inputs_v1(void);
  enum KadOeScalarTypeV1
  {
    KAD_OE_INT32_V1 = 1u
  };
  enum KadOeScalarCapabilityV1
  {
    KAD_OE_READ_V1 = 1u,
    KAD_OE_WRITE_V1 = 2u,
    KAD_OE_FUNCTION_V1 = 4u,
    KAD_OE_NATIVE_LTO_V1 = 8u
  };
  typedef struct KadOeScalarV1
  {
    char key[KAD_OE_KEY_BYTES_V1]; /* Canonical native option spelling.  */
    uint32_t type, capabilities, origin, reserved;
    int32_t value, minimum, maximum;
  } KadOeScalarV1;
  typedef struct KadOeActionV1
  {
    char key[KAD_OE_KEY_BYTES_V1];
    uint32_t type, reserved;
    int32_t value;
  } KadOeActionV1;
  typedef struct KadOeFrontendRequestApiV1
  {
    uint32_t size, abi_version;
    KadOeFrontendRequestV12 original;
    const KadOeScalarV1 *scalars;
    uint32_t scalar_count, reserved;
  } KadOeFrontendRequestApiV1;
  typedef struct KadOeFrontendResponseApiV1
  {
    uint32_t size, abi_version;
    KadOeFrontendResponseV12 original;
    const KadOeActionV1 *actions;
    uint32_t action_count, execution_flags; /* 0 or GENERIC_NATIVE.  */
  } KadOeFrontendResponseApiV1;
  typedef int32_t (*KadOeFrontendApiV1) (const KadOeFrontendRequestApiV1 *,
					 KadOeFrontendResponseApiV1 *);
  int32_t kad_oe_frontend_api_v1 (const KadOeFrontendRequestApiV1 *,
				  KadOeFrontendResponseApiV1 *);
  typedef struct KadOeFunctionRequestApiV1
  {
    uint32_t size, abi_version;
    KadOeFunctionRequestV12 original;
    const KadOeScalarV1 *scalars;
    uint32_t scalar_count, reserved;
  } KadOeFunctionRequestApiV1;
  typedef struct KadOeFunctionResponseApiV1
  {
    uint32_t size, abi_version;
    KadOeFunctionResponseV12 original;
    const KadOeActionV1 *actions; /* Exact subset of approved TU actions.  */
    uint32_t action_count, reserved;
  } KadOeFunctionResponseApiV1;
  typedef int32_t (*KadOeFunctionApiV1) (const KadOeFunctionRequestApiV1 *,
					 KadOeFunctionResponseApiV1 *);
  int32_t kad_oe_function_api_v1 (const KadOeFunctionRequestApiV1 *,
				  KadOeFunctionResponseApiV1 *);
  /* Optional capability handshake: the same V1 records, but
   * original.retained_actions may also retain previously approved
   * comparison/renaming scalar actions.  Callers of V1 and V12 never receive
   * those additional bits.  */
  int32_t kad_oe_function_api_v2 (const KadOeFunctionRequestApiV1 *,
				  KadOeFunctionResponseApiV1 *);
  typedef struct KadOeDriverRequestApiV1
  {
    uint32_t size, abi_version;
    KadOeDriverRequestV12 original;
    /* Effective explicitly decoded scalar requests only.  Frontend defaults
     * are not available at the driver stage and must not be inferred here.  */
    const KadOeScalarV1 *scalars;
    uint32_t scalar_count, reserved;
  } KadOeDriverRequestApiV1;
  typedef int32_t (*KadOeDriverApiV1) (const KadOeDriverRequestApiV1 *,
				       KadOeDriverResponseV12 *);
  int32_t kad_oe_driver_api_v1 (const KadOeDriverRequestApiV1 *,
				KadOeDriverResponseV12 *);
  /* The fixed generic execution class uses the native option stream for its
   * values.  The component checks actual source, platform and guard semantics;
   * unknown required input never falls back to an optional legacy call.  */
  typedef int32_t (*KadOeLtoApiV1) (const KadOeLtoRequestV12 *,
				    KadOeLtoResponseV12 *);
  int32_t kad_oe_lto_api_v1 (const KadOeLtoRequestV12 *, KadOeLtoResponseV12 *);

/* Borrow option arguments from the component. The consumer verifies the
   provider and its output. The caller supplies the executable, inputs,
   output, profile and function-selection arguments. */
#define KAD_OE_BOLT_API_V1 1u
#define KAD_OE_BOLT_ARGUMENTS_MAX_V1 32u
#define KAD_OE_BOLT_ARGUMENT_BYTES_V1 256u
#define KAD_OE_BOLT_ARGUMENT_TOTAL_V1 4096u
  typedef struct KadOeBoltArgumentsV1
  {
    uint32_t size, abi_version, count, reserved;
    const char *const
	*arguments; /* Each token is NUL terminated; image lifetime.  */
  } KadOeBoltArgumentsV1;
  typedef int32_t (*KadOeBoltArgumentsFnV1) (KadOeBoltArgumentsV1 *);
  int32_t kad_oe_bolt_arguments_v1 (KadOeBoltArgumentsV1 *);
#ifdef __cplusplus
}
#endif
#pragma pop_macro ("align_loops")
#pragma pop_macro ("align_labels")
#pragma pop_macro ("align_jumps")
#endif
