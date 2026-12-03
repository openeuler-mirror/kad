/* Optional KAD frontend bridge.
   SPDX-License-Identifier: GPL-3.0-or-later  */
#include "config.h"
#define INCLUDE_DLFCN_H
#include "system.h"
#include "coretypes.h"
#include "backend.h"
#include "tree.h"
#include "target.h"
#include "tm_p.h"
#include "flags.h"
#include "opts.h"
#include "toplev.h"
#include "langhooks.h"
#include "diagnostic-core.h"
#include "kad-adapter.h"
#include <oe-compiler-extension.h>
#include <kad-install.h>
#include <kad-compatibility.h>
#include "kad14/compatibility-keys.h"
#include <oe-native-architecture.h>
/* flags.h uses these helper names; this adapter only reads flag_align_*. */
#undef align_jumps
#undef align_labels
#undef align_loops
#include "kad-product-abi.h"
#include "kad-native-scalars.h"
#include "kad-lto.h"
#include "kad-main.h"
#include "cgraph.h"
#include "tree-pass.h"
#include <set>
#include <string>

extern "C" const Kad14CompilerAttachV1 *kad_oe_compiler_abi_v1 ();
static const KadGuardTextV1 *kad_guard;
static bool kad_selected;
static KadOeFunctionV6 kad_function_filter;
static KadOeFunctionV12 kad_native_function_filter;
static unsigned kad_native_selected;
static unsigned kad_legacy_selected;
static bool kad_legacy_function_capable;
static int kad_legacy_original[2];
static int kad_legacy_values[2];

static unsigned
kad_function_actions ()
{
  return kad_native_selected | kad_legacy_selected;
}

static unsigned
kad_function_response_actions ()
{
  return kad_native_selected
	 | (kad_legacy_function_capable ? kad_legacy_selected : 0);
}
static KadOeFunctionApiV1 kad_scalar_function_filter;
static bool kad_function_scalar_inputs;
struct kad_scalar_selection
{
  KadOeActionV1 action;
  unsigned index;
  int original;
};
static auto_vec<kad_scalar_selection> kad_scalar_selected;
static KadOeNativeOptionV8 kad_native_original[KAD_OPTIONS_V12];
static const char *kad_native_original_alignment;
static KadOeBoltFunctionV7 kad_bolt_filter;
static bool kad_bolt_selected;
static bool kad_lto_validated;
/* Aggregate only facts from the inputs actually read by native LTO.  Defer
   changing the default until every input has passed its existing checks.  */
static unsigned kad_lto_partition;
static bool kad_lto_keep_native_partition;

const KadGuardTextV1 *
kad_frontend_guard ()
{
  return kad_guard;
}

bool
kad_frontend_selected ()
{
  return kad_selected;
}

bool
kad_frontend_lto_sections_selected ()
{
  return (kad_native_selected
	  & (kad_oe_option_action_v12 (KAD_FUNCTION_SECTIONS_V12)
	     | kad_oe_option_action_v12 (KAD_DATA_SECTIONS_V12)))
	 != 0;
}

/* These IDs have fixed execution semantics; qualification and list membership
   remain entirely in Core.  String alignment values are not truncated into a
   numeric range.  Explicit composite strings remain authoritative.  */
static int32_t kad_native_values[KAD_OPTIONS_V12];
static const char *kad_native_alignment_value;
static int32_t kad_gimple_ifcvt_value;
static int32_t kad_gimple_ifcvt_original;
static bool kad_native_group_allows (unsigned);

static bool
kad_frontend_origins_valid (const KadOeFrontendRequestV12 &r,
			    const KadOeFrontendResponseV12 &out,
			    unsigned selected)
{
  const KadOeFrontendRequestV3 &f = r.original.frontend.frontend;
  if (((selected & KAD_COMPARISONS_ACTION_V12)
       && (f.comparisons_origin != KAD_OE_DEFAULT_V3
	   || f.comparisons_value == out.comparisons_value))
      || ((selected & KAD_REGISTER_RENAMING_ACTION_V12)
	  && (f.renaming_origin != KAD_OE_DEFAULT_V3 || f.renaming_value < 0
	      || f.renaming_value == out.renaming_value))
      || ((selected & KAD_GIMPLE_IFCVT_ACTION_V12)
	  && (r.original.frontend.gimple_ifcvt_origin != KAD_OE_DEFAULT_V3
	      || r.original.frontend.gimple_ifcvt_value
		     == out.gimple_ifcvt_value)))
    return false;
  for (unsigned i = 0; i < KAD_OPTIONS_V12; ++i)
    if ((selected & kad_oe_option_action_v12 (i))
	&& (r.options[i].origin != KAD_OE_DEFAULT_V3 || !r.options[i].allows
	    || r.options[i].value == out.options[i]))
      return false;
  if (selected & KAD_OE_AUTOMATIC_BOLT_V7)
    {
      const KadOeNativeOptionV8 &bolt = r.original.options[KAD_BOLT_V8];
      if (f.lto || !bolt.allows || bolt.value
	  || bolt.origin != KAD_OE_DEFAULT_V3)
	return false;
      for (unsigned i = KAD_SECTIONS_V8; i < KAD_OPTIONS_V8; ++i)
	if ((out.native_link.selected & (1u << i))
	    && r.original.options[i].origin != KAD_OE_DEFAULT_V3)
	  return false;
    }
  return true;
}

static const KadOeScalarV1 *
kad_scalar_find (const auto_vec<KadOeScalarV1> &facts, const char *key)
{
  for (unsigned i = 0; i < facts.length (); ++i)
    if (!strcmp (facts[i].key, key))
      return &facts[i];
  return NULL;
}

static bool
kad_prepare_scalar_actions (const KadOeFrontendResponseApiV1 &response,
			    const auto_vec<KadOeScalarV1> &facts)
{
  if (response.action_count > KAD_OE_ACTIONS_MAX_V1
      || (response.action_count && !response.actions)
      || (response.execution_flags != 0
	  && response.execution_flags != KAD_OE_GENERIC_NATIVE_V1)
      || (!!response.action_count != !!response.execution_flags))
    return false;
  for (unsigned i = 0; i < response.action_count; ++i)
    {
      const KadOeActionV1 &action = response.actions[i];
      if (!memchr (action.key, 0, sizeof action.key)
	  || action.type != KAD_OE_INT32_V1 || action.reserved)
	return false;
      const KadOeScalarV1 *fact = kad_scalar_find (facts, action.key);
      if (!fact || !(fact->capabilities & KAD_OE_WRITE_V1)
	  || fact->origin != KAD_OE_DEFAULT_V3 || fact->value == action.value
	  || action.value < fact->minimum || action.value > fact->maximum)
	return false;
      unsigned index;
      for (index = 0; index < cl_options_count; ++index)
	if (!strcmp (cl_options[index].opt_text, action.key))
	  break;
      if (index == cl_options_count)
	return false;
      for (unsigned j = 0; j < kad_scalar_selected.length (); ++j)
	if (kad_scalar_selected[j].index == index)
	  return false;
      kad_scalar_selection selected = { action, index, fact->value };
      kad_scalar_selected.safe_push (selected);
    }
  return true;
}

static void
kad_scalar_set (unsigned index, int value)
{
  /* These capabilities are native saved integer parameters or leaf booleans.
     There is no option group or special handler to replay, and no explicit-set
     mutation.  */
  kad_write_default (index, value);
}

static bool
kad_apply_scalar_function (const KadOeFunctionResponseApiV1 &response,
			   const auto_vec<KadOeScalarV1> &facts,
			   bool restore_inherited = false)
{
  if (response.size != sizeof response || response.abi_version != KAD_OE_API_V1
      || response.reserved
      || response.action_count > kad_scalar_selected.length ()
      || response.original.size != sizeof response.original
      || response.original.abi_version != 12
      || (response.original.retained_actions
	  & ~kad_function_response_actions ())
      || (response.action_count && !response.actions))
    return false;
  bool retained[KAD_OE_ACTIONS_MAX_V1] = {};
  for (unsigned i = 0; i < response.action_count; ++i)
    {
      const KadOeActionV1 &a = response.actions[i];
      if (!memchr (a.key, 0, sizeof a.key) || a.type != KAD_OE_INT32_V1
	  || a.reserved)
	return false;
      unsigned j;
      for (j = 0; j < kad_scalar_selected.length (); ++j)
	if (!strcmp (a.key, kad_scalar_selected[j].action.key))
	  break;
      if (j == kad_scalar_selected.length () || retained[j]
	  || a.value != kad_scalar_selected[j].action.value)
	return false;
      const KadOeScalarV1 *fact = kad_scalar_find (facts, a.key);
      if (!fact || fact->origin != KAD_OE_DEFAULT_V3)
	return false;
      retained[j] = true;
    }
  for (unsigned i = 0; i < kad_scalar_selected.length (); ++i)
    {
      const kad_scalar_selection &selected = kad_scalar_selected[i];
      const KadOeScalarV1 *fact = kad_scalar_find (facts, selected.action.key);
      if (!fact || fact->origin != KAD_OE_DEFAULT_V3)
	continue;
      if (!retained[i])
	continue;
      if (!restore_inherited)
	kad_scalar_set (selected.index, selected.action.value);
      else if (fact->value == selected.action.value)
	kad_scalar_set (selected.index, selected.original);
    }
  return true;
}

/* The target option is declared Optimization, not Save, in aarch64.opt.
   Native optimization nodes (including their explicit masks) therefore own
   its per-function and LTO state.  Other native targets have no such field.  */
static int
kad_mul_widen128_value ()
{
#ifdef AARCH64_ABI_DEFAULT
  return flag_aarch64_mul_widen128;
#else
  return 0;
#endif
}

static bool
kad_mul_widen128_explicit ()
{
#ifdef AARCH64_ABI_DEFAULT
  return OPTION_SET_P (flag_aarch64_mul_widen128);
#else
  return false;
#endif
}

/* Some native composite options deliberately leave their derived parameter
   explicit bits clear.  Preserve that user intent without changing GCC's
   option ordering or manufacturing native explicit-set bits.  */
static bool
kad_inline_limit_explicit ()
{
  for (unsigned i = 0; i < save_decoded_options_count; ++i)
    if (!save_decoded_options[i].errors
	&& save_decoded_options[i].opt_index == OPT_finline_limit_)
      return true;
  return false;
}

/* The native CFGO handler writes its parameter bundle for both positive and
   negative decoded forms, including the directory variants.  */
static bool
kad_cfgo_parameter_bundle ()
{
  for (unsigned i = 0; i < save_decoded_options_count; ++i)
    if (!save_decoded_options[i].errors)
      switch (save_decoded_options[i].opt_index)
	{
	case OPT_fcfgo_profile_generate:
	case OPT_fcfgo_profile_generate_:
	case OPT_fcfgo_profile_use:
	case OPT_fcfgo_profile_use_:
	  return true;
	default:
	  break;
	}
  return false;
}

static void
kad_native_facts (KadOeNativeOptionV8 *fields)
{
  int alignment = 0;
  if (flag_align_functions)
    {
      alignment = INT32_MIN;
      if (str_align_functions && *str_align_functions)
	{
	  char *end;
	  unsigned long value = strtoul (str_align_functions, &end, 10);
	  if (!*end && value <= 65536)
	    alignment = value;
	}
    }
  int values[KAD_OPTIONS_V12] = { alignment,
				  flag_function_sections,
				  flag_data_sections,
				  param_early_inlining_insns,
				  param_max_inline_insns_auto,
				  param_inline_unit_growth,
				  flag_preserve_vect_idioms,
				  flag_lim_after_jam,
				  flag_tree_loop_invariant_split,
				  flag_ipa_array_load_inline,
				  flag_component_type_flow,
				  flag_unsafe_dynamic_cast_cache,
				  flag_inline_memcmp,
				  flag_tree_constant_byte_range,
				  flag_tree_immutable_loop_specialization,
				  flag_ipa_value_specialization,
				  flag_tree_static_byte_cfg,
				  flag_tree_bitset_store_coalescing,
				  flag_tree_phiprop_disjoint_stores,
				  flag_bit_scan_loop_idiom,
				  kad_mul_widen128_value (),
				  flag_debruijn_clz,
				  flag_tree_replacement_index_prefetch };
  bool explicit_options[KAD_OPTIONS_V12] = {
    OPTION_SET_P (flag_align_functions) || OPTION_SET_P (str_align_functions),
    OPTION_SET_P (flag_function_sections),
    OPTION_SET_P (flag_data_sections),
    OPTION_SET_P (param_early_inlining_insns),
    OPTION_SET_P (param_max_inline_insns_auto) || kad_inline_limit_explicit (),
    OPTION_SET_P (param_inline_unit_growth),
    OPTION_SET_P (flag_preserve_vect_idioms),
    OPTION_SET_P (flag_lim_after_jam),
    OPTION_SET_P (flag_tree_loop_invariant_split),
    OPTION_SET_P (flag_ipa_array_load_inline),
    OPTION_SET_P (flag_component_type_flow),
    OPTION_SET_P (flag_unsafe_dynamic_cast_cache),
    OPTION_SET_P (flag_inline_memcmp),
    OPTION_SET_P (flag_tree_constant_byte_range),
    OPTION_SET_P (flag_tree_immutable_loop_specialization),
    OPTION_SET_P (flag_ipa_value_specialization),
    OPTION_SET_P (flag_tree_static_byte_cfg),
    OPTION_SET_P (flag_tree_bitset_store_coalescing),
    OPTION_SET_P (flag_tree_phiprop_disjoint_stores),
    OPTION_SET_P (flag_bit_scan_loop_idiom),
    kad_mul_widen128_explicit (),
    OPTION_SET_P (flag_debruijn_clz),
    OPTION_SET_P (flag_tree_replacement_index_prefetch)
  };
  const bool cfgo_bundle = kad_cfgo_parameter_bundle ();
  for (unsigned i = 0; i < KAD_OPTIONS_V12; ++i)
    fields[i] = { values[i],
		  explicit_options[i] ? KAD_OE_EXPLICIT_V3
		  : cfgo_bundle
			  && (i == KAD_EARLY_INLINING_V12
			      || i == KAD_MAX_INLINE_AUTO_V12
			      || i == KAD_INLINE_UNIT_GROWTH_V12)
		      ? KAD_OE_BUNDLE_V3
		  : i == KAD_FUNCTION_SECTIONS_V12 && flag_auto_bolt
		      ? KAD_OE_BUNDLE_V3
		      : KAD_OE_DEFAULT_V3,
		  kad_native_group_allows (i) };
#ifndef AARCH64_ABI_DEFAULT
  fields[KAD_MUL_WIDEN128_V12].allows = 0;
#endif
}

/* Match native EnabledBy defaults for the four group options, without
   manufacturing explicit-set bits.  Child options remain independently
   authoritative, including compatibility aliases decoded by GCC.  */
static int kad_native_original_children[9];
static void
kad_native_children (unsigned parent, bool enable, bool capture = false)
{
#define KAD_CHILD(PARENT, FIELD, OPTION, INDEX) \
  do \
    { \
      if (parent == PARENT) \
	{ \
	  if (capture) \
	    kad_native_original_children[INDEX] = FIELD; \
	  else if (!global_options_set.x_##FIELD) \
	    kad_write_default (OPTION, enable ? 1 : kad_native_original_children[INDEX]); \
	} \
    } \
  while (0)
  KAD_CHILD (KAD_INLINE_MEMCMP_V12, flag_inline_small_memcmp_equality, OPT_finline_memcmp_small_equality, 0);
  KAD_CHILD (KAD_INLINE_MEMCMP_V12, flag_inline_memcmp_prefix, OPT_finline_memcmp_prefix, 1);
  KAD_CHILD (KAD_CONSTANT_BYTE_RANGE_V12, flag_tree_constant_byte_range_cursor, OPT_ftree_constant_byte_range_cursor,
	     2);
  KAD_CHILD (KAD_IMMUTABLE_LOOP_SPECIALIZATION_V12,
	     flag_tree_immutable_cursor_specialization, OPT_ftree_immutable_loop_specialization_cursor, 3);
  KAD_CHILD (KAD_IPA_VALUE_SPECIALIZATION_V12, flag_ipa_immutable_clone_budget, OPT_fipa_value_specialization_clone_budget,
	     4);
  KAD_CHILD (KAD_IPA_VALUE_SPECIALIZATION_V12,
	     flag_ipa_loop_value_specialization, OPT_fipa_value_specialization_loop, 5);
  KAD_CHILD (KAD_IPA_VALUE_SPECIALIZATION_V12,
	     flag_ipa_shared_loop_value_specialization, OPT_fipa_value_specialization_shared_loop, 6);
  KAD_CHILD (KAD_IPA_VALUE_SPECIALIZATION_V12,
	     flag_ipa_bounded_cold_immutable_specialization, OPT_fipa_value_specialization_cold, 7);
  KAD_CHILD (KAD_IPA_VALUE_SPECIALIZATION_V12,
	     flag_ipa_immutable_helper_expansion, OPT_fipa_value_specialization_helper_expansion, 8);
#undef KAD_CHILD
}

static bool
kad_native_group_allows (unsigned parent)
{
  /* inline-memcmp itself only supplies defaults to two mechanisms.  With
     neither available it has no automatic work left.  The other three parent
     flags also enable algorithms of their own, independently of children.
     Retain inherited non-explicit children in a selected producer.  */
  const bool inherited
      = (kad_native_selected & kad_oe_option_action_v12 (parent)) != 0;
#define KAD_CHILD_ALLOWS(FIELD) \
  (!global_options_set.x_##FIELD && (FIELD != 1 || inherited))
  switch (parent)
    {
    case KAD_INLINE_MEMCMP_V12:
      return KAD_CHILD_ALLOWS (flag_inline_small_memcmp_equality)
	     || KAD_CHILD_ALLOWS (flag_inline_memcmp_prefix);
    default:
      return true;
    }
#undef KAD_CHILD_ALLOWS
}

static void
kad_native_set (unsigned option, int value, const char *alignment = NULL)
{
  switch (option)
    {
    case KAD_ALIGN_FUNCTIONS_V12:
      kad_write_default (OPT_falign_functions, value != 0, alignment);
      break;
    case KAD_FUNCTION_SECTIONS_V12:
      kad_write_default (OPT_ffunction_sections, value);
      break;
    case KAD_DATA_SECTIONS_V12:
      kad_write_default (OPT_fdata_sections, value);
      break;
    case KAD_EARLY_INLINING_V12:
      kad_write_default (OPT__param_early_inlining_insns_, value);
      break;
    case KAD_MAX_INLINE_AUTO_V12:
      kad_write_default (OPT__param_max_inline_insns_auto_, value);
      break;
    case KAD_INLINE_UNIT_GROWTH_V12:
      kad_write_default (OPT__param_inline_unit_growth_, value);
      break;
    case KAD_PRESERVE_VECT_IDIOMS_V12:
      kad_write_default (OPT_fpreserve_vect_idioms, value);
      break;
    case KAD_LIM_AFTER_JAM_V12:
      kad_write_default (OPT_flim_after_jam, value);
      break;
    case KAD_LOOP_INVARIANT_SPLIT_V12:
      kad_write_default (OPT_ftree_loop_invariant_split, value);
      break;
    case KAD_IPA_ARRAY_LOAD_INLINE_V12:
      kad_write_default (OPT_fipa_array_load_inline, value);
      break;
    case KAD_COMPONENT_TYPE_FLOW_V12:
      kad_write_default (OPT_fcomponent_type_flow, value);
      break;
    case KAD_UNSAFE_DYNAMIC_CAST_CACHE_V12:
      kad_write_default (OPT_funsafe_dynamic_cast_cache, value);
      break;
    case KAD_INLINE_MEMCMP_V12:
      kad_write_default (OPT_finline_memcmp, value);
      break;
    case KAD_CONSTANT_BYTE_RANGE_V12:
      kad_write_default (OPT_ftree_constant_byte_range, value);
      break;
    case KAD_IMMUTABLE_LOOP_SPECIALIZATION_V12:
      kad_write_default (OPT_ftree_immutable_loop_specialization, value);
      break;
    case KAD_IPA_VALUE_SPECIALIZATION_V12:
      kad_write_default (OPT_fipa_value_specialization, value);
      break;
    case KAD_STATIC_BYTE_CFG_V12:
      kad_write_default (OPT_ftree_static_byte_cfg, value);
      break;
    case KAD_BITSET_STORE_COALESCING_V12:
      kad_write_default (OPT_ftree_bitset_store_coalescing, value);
      break;
    case KAD_PHIPROP_DISJOINT_STORES_V12:
      kad_write_default (OPT_ftree_phiprop_disjoint_stores, value);
      break;
    case KAD_BIT_SCAN_LOOP_IDIOM_V12:
      kad_write_default (OPT_fbit_scan_loop_idiom, value);
      break;
    case KAD_MUL_WIDEN128_V12:
#ifdef AARCH64_ABI_DEFAULT
      kad_write_default (OPT_mmul_widen128, value);
      break;
#else
      gcc_unreachable ();
#endif
    case KAD_DEBRUIJN_CLZ_V12:
      kad_write_default (OPT_fdebruijn_clz, value);
      break;
    case KAD_REPLACEMENT_INDEX_PREFETCH_V12:
      kad_write_default (OPT_ftree_replacement_index_prefetch, value);
      break;
    default:
      gcc_unreachable ();
    }
  kad_native_children (option, value != 0);
}

/* -fprofile-generate has no variable of its own.  Recover its final intent
   from decoded options (not argv strings or profile-directory metadata).
   The final instrumentation flags below still decide whether it is active.  */
static bool
kad_pgo_generate_requested ()
{
  bool enabled = false;
  for (unsigned int i = 0; i < save_decoded_options_count; ++i)
    switch (save_decoded_options[i].opt_index)
      {
      case OPT_fprofile_generate:
	enabled = save_decoded_options[i].value != 0;
	break;
      case OPT_fprofile_generate_:
	enabled = true;
	break;
      default:
	break;
      }
  return enabled;
}

/* Native postprocessing may re-enable profile values after an explicit
   negative.  Preserve the final decoded user polarity independently.  */
static bool
kad_collection_explicit_positive (unsigned option)
{
  bool enabled = false;
  for (unsigned i = 0; i < save_decoded_options_count; ++i)
    if (save_decoded_options[i].opt_index == option)
      enabled = save_decoded_options[i].value != 0;
  return enabled;
}

static KadOeFrontendRequestV3
kad_request ()
{
  KadOeFrontendRequestV3 r = {};
  r.size = sizeof r;
  r.abi_version = 3;
  /* Language postprocessing changes these to GNU C11, GNU C++17, or
     GNU Fortran2008 etc.
     The base hook initializer's unsuffixed spelling is not stable here.  */
  r.language = !strncmp (lang_hooks.name, "GNU C++", 7)	       ? 1
	       : !strncmp (lang_hooks.name, "GNU C", 5)	       ? 0
	       : !strncmp (lang_hooks.name, "GNU Fortran", 11) ? 3
							       : 2;
  r.optimization = optimize;
  r.size_mode = optimize_size != 0;
  r.automatic_off = flag_kad_mode != 0;
  /* Bare -flto is represented by a non-null empty string.  */
  r.lto = flag_lto != NULL || in_lto_p || flag_ltrans || flag_wpa;
  /* PIC producer LTO requires a validated driver context. Reject known shared
   and relocatable outputs. An object alone does not establish a final link. */
  const bool native_context_candidate = flag_kad_context_fd >= 3;
  r.output_allows_auto = !flag_syntax_only && !flag_preprocess_only
			 && (!flag_pic || flag_pie || native_context_candidate)
			 && !flag_ltrans && !flag_wpa;
  r.native_lp64_le = POINTER_SIZE == 64 && LONG_TYPE_SIZE == 64
		     && !BYTES_BIG_ENDIAN && sizeof (void *) == 8;
  if (kad_pgo_generate_requested ()
      && (profile_arc_flag || flag_profile_values))
    r.generate |= KAD_OE_PGO_V3;
  if (flag_cfgo_profile_generate)
    r.generate |= KAD_OE_CFGO_V3;
  if (flag_csprofile_generate)
    r.generate |= KAD_OE_CS_V3;
  if (flag_profile_use)
    r.use |= KAD_OE_PGO_V3;
  if (flag_cfgo_profile_use)
    r.use |= KAD_OE_CFGO_V3;
  if (flag_csprofile_use)
    r.use |= KAD_OE_CS_V3;
  if (flag_auto_profile)
    r.use |= KAD_OE_AFDO_V3;
  if (flag_bolt_use)
    r.use |= KAD_OE_BOLT_V3;
  if (flag_auto_bolt)
    r.prepare |= KAD_OE_BOLT_V3;
  if (flag_branch_probabilities && !r.use)
    r.use |= KAD_OE_BRANCH_USE_V3;
  r.standalone_arcs_or_values
      = !r.generate
	&& ((profile_arc_flag
	     && (!r.use
		 || kad_collection_explicit_positive (OPT_fprofile_arcs)))
	    || (flag_profile_values
		&& (!r.use
		    || kad_collection_explicit_positive (
			OPT_fprofile_values))));
  r.coverage
      = flag_test_coverage || condition_coverage_flag || flag_sanitize_coverage;
  r.unknown_profiling = profile_flag != 0;
  r.comparisons_value = flag_ifcvt_allow_complicated_cmps;
  r.renaming_value = param_ifcvt_allow_register_renaming;
  /* Neither field is assigned by this revision's public CFGO/FDO bundle.
     Do not label every unset field a bundle merely because CFGO is active.
     opts_set includes explicit negative options, which must stay explicit.  */
  r.comparisons_origin = OPTION_SET_P (flag_ifcvt_allow_complicated_cmps)
			     ? KAD_OE_EXPLICIT_V3
			     : KAD_OE_DEFAULT_V3;
  r.renaming_origin = OPTION_SET_P (param_ifcvt_allow_register_renaming)
			  ? KAD_OE_EXPLICIT_V3
			  : KAD_OE_DEFAULT_V3;
  return r;
}

/* CFGO's public bundle writes this option, including a negative bundle.
   Report its native origin; Core alone chooses scenes and automatic deltas.
   An explicit algorithm option always wins over the public bundle.  */
static unsigned
kad_gimple_ifcvt_origin ()
{
  if (OPTION_SET_P (flag_if_conversion_gimple))
    return KAD_OE_EXPLICIT_V3;
  for (unsigned i = 0; i < save_decoded_options_count; ++i)
    switch (save_decoded_options[i].opt_index)
      {
      case OPT_fcfgo_profile_generate:
      case OPT_fcfgo_profile_generate_:
      case OPT_fcfgo_profile_use:
      case OPT_fcfgo_profile_use_:
	return KAD_OE_BUNDLE_V3;
      default:
	break;
      }
  return KAD_OE_DEFAULT_V3;
}

/* These companions are not assigned by this tree's CFGO bundle.  Native
   explicit BOLT has its own companion bundle, and remains on its old path.  */
static unsigned
kad_bolt_origin (bool explicit_option)
{
  return explicit_option  ? KAD_OE_EXPLICIT_V3
	 : flag_auto_bolt ? KAD_OE_BUNDLE_V3
			  : KAD_OE_DEFAULT_V3;
}

static bool
kad_bolt_explicit_option ()
{
  for (unsigned i = 0; i < save_decoded_options_count; ++i)
    if (save_decoded_options[i].opt_index == OPT_fauto_bolt
	|| save_decoded_options[i].opt_index == OPT_fauto_bolt_)
      return true;
  return OPTION_SET_P (flag_auto_bolt);
}

static bool
kad_bolt_custom_requested ()
{
  for (unsigned i = 0; i < save_decoded_options_count; ++i)
    if (save_decoded_options[i].opt_index == OPT_fbolt_option_
	|| save_decoded_options[i].opt_index == OPT_fbolt_target_)
      return true;
  return false;
}

static bool
kad_bolt_capable ()
{
  return flag_kad_context_fd >= 3 && flag_profile_use && !flag_auto_bolt
	 && !flag_live_patching && !profile_flag
	 && !flag_patchable_function_entry && targetm.have_prologue ()
	 && targetm.have_epilogue ();
}

static void
kad_bolt_facts (KadOeFrontendRequestV7 &r)
{
  unsigned capable = kad_bolt_capable ();
  r.native_lto = r.frontend.lto;
  r.auto_bolt = { flag_auto_bolt != 0,
		  kad_bolt_origin (kad_bolt_explicit_option ()), capable };
  r.function_sections
      = { flag_function_sections != 0,
	  kad_bolt_origin (OPTION_SET_P (flag_function_sections)), capable };
  r.ipa_ra = { flag_ipa_ra != 0, kad_bolt_origin (OPTION_SET_P (flag_ipa_ra)),
	       capable };
  r.align_jumps = { flag_align_jumps != 0,
		    kad_bolt_origin (OPTION_SET_P (flag_align_jumps)
				     || OPTION_SET_P (str_align_jumps)),
		    capable };
  r.align_labels = { flag_align_labels != 0,
		     kad_bolt_origin (OPTION_SET_P (flag_align_labels)
				      || OPTION_SET_P (str_align_labels)),
		     capable };
  r.align_loops = { flag_align_loops != 0,
		    kad_bolt_origin (OPTION_SET_P (flag_align_loops)
				     || OPTION_SET_P (str_align_loops)),
		    capable };
}

/* Loading stays lazy for an ordinary/off LTO consumer.  A controlled input
   makes the dependency mandatory, even when new automatic actions are off.  */
static void *
kad_component (bool required)
{
#if defined (__linux__) && defined (ENABLE_PLUGIN)
  /* Do not let an optional-discovery gate suppress required LTO metadata or
     an explicitly inherited component reference.  */
  if (!required && !oe_native_discovery_supported () && flag_kad_context_fd < 0
      && flag_kad_install_fd < 0 && !flag_kad_generation)
    return NULL;
  static void *handle;
  if (handle)
    return handle;
  int installed = kad_install_open (
      kad_oe_compiler_abi_v1 (), flag_kad_generation, flag_kad_install_fd,
      flag_kad_context_fd >= 0, false, required);
  if (installed < 0)
    return NULL;
  if (installed > 0)
    return (void *)&handle;
  if (required || flag_kad_context_fd >= 0 || flag_kad_install_fd >= 0
      || flag_kad_generation)
    error_at (UNKNOWN_LOCATION,
	      "controlled compiler input requires an installed component");
  return NULL;
#else
  if (required)
    error_at (UNKNOWN_LOCATION, "controlled compiler input is unsupported");
  return NULL;
#endif
}

static void *
kad_symbol (const char *name, bool required)
{
#if defined (__linux__) && defined (ENABLE_PLUGIN)
  void *handle = kad_component (required);
  if (!handle)
    return NULL;
  dlerror ();
  void *symbol = kad_install_active ()
		     ? (required ? kad_install_symbol (name)
				 : kad_install_symbol (name, false))
		     : dlsym (handle, name);
  if (dlerror () || !symbol)
    {
      if (required)
	error_at (UNKNOWN_LOCATION,
		  "incompatible controlled compiler component ABI");
      return NULL;
    }
  return symbol;
#else
  (void)name;
  kad_component (required);
  return NULL;
#endif
}

const KadGuardTextCompatV1 *
kad_frontend_guard_compat (const KadGuardTextV1 *primary)
{
#if defined (__linux__) && defined (ENABLE_PLUGIN)
  if (!primary || primary != kad_guard)
    return NULL;
  void *handle = kad_component (true);
  if (!handle)
    return NULL;
  dlerror ();
  void *symbol = kad_install_active ()
		     ? kad_install_symbol ("kad14_guard_compat_v1", false)
		     : dlsym (handle, "kad14_guard_compat_v1");
  if (dlerror () || !symbol)
    return NULL;
  typedef const KadGuardTextCompatV1 *(*query_type) (const KadGuardTextV1 *);
  return kad_function_pointer<query_type> (symbol) (primary);
#else
  (void)primary;
  return NULL;
#endif
}

static bool
kad_guard_valid (const KadGuardTextV1 *guard)
{
  return guard && guard->size == sizeof *guard
	 && guard->abi_version == KAD_GUARD_ABI_VERSION
	 && guard->guard_abi == KAD_GUARD_ABI_VERSION
	 && !guard->development_test && guard->text && guard->text_length
	 && guard->entry_symbol && guard->startup_symbol
	 && guard->contract_digest && guard->policy_digest;
}

static KadOeLtoOriginV4
kad_origin_request (const kad_lto_origin &p)
{
  KadOeLtoOriginV4 r
      = { p.tcid,	  p.combination,    p.recipe, p.scenarios,
	  p.prepare,	  p.generate,	    p.use,    p.actions,
	  p.restrictions, p.main_obligation };
  return r;
}

/* Stable compiler/source protocol, not the currently installed artifact's
   version, model training source, build recipe or compiler image digest.  */
static bool
kad_customer_origin_compatible (const kad_lto_origin &origin)
{
  return origin.tcid && origin.combination && origin.recipe
	 && !strcmp (origin.tcid, KAD14_OE_COMPAT_KEY)
	 && !strcmp (origin.combination, KAD14_OE_LTO_COMPAT)
	 && !strcmp (origin.recipe, KAD14_LTO_SEMANTICS)
	 && origin.main_obligation == 1;
}

static bool
kad_consume_origin (const kad_lto_origin &origin, const char *file)
{
  const unsigned abi = 12;
  KadOeLtoV12 consume = kad_function_pointer<KadOeLtoV12> (kad_symbol (
      (origin.actions & KAD_OE_GENERIC_NATIVE_V1) ? "kad_oe_lto_api_v1"
						  : "kad_oe_lto_v12",
      true));
  if (!consume)
    return false;
  KadOeLtoRequestV12 request = {};
  request.size = sizeof request;
  request.abi_version = abi;
  request.operation = KAD_OE_LTO_CONSUME_V4;
  request.frontend = kad_request ();
  request.frontend.output_allows_auto
      = (flag_lto_linker_output == LTO_LINKER_OUTPUT_EXEC
	 || flag_lto_linker_output == LTO_LINKER_OUTPUT_PIE)
	&& flag_incremental_link == INCREMENTAL_LINK_NONE;
  request.origin = kad_origin_request (origin);
  if (kad_install_customer () && !kad_customer_origin_compatible (origin))
    {
      error_at (
	  UNKNOWN_LOCATION,
	  "incompatible controlled compiler protocol: %s; "
	"recompile from source",
	  file);
      return false;
    }
  KadOeLtoResponseV12 response = {};
  response.size = sizeof response;
  response.abi_version = abi;
  int32_t status = consume (&request, &response);
  if (status || response.size != sizeof response || response.abi_version != abi
      || response.selected || response.main_obligation != 1 || response.reserved
      || (flag_wpa && response.partition == KAD_PARTITION_NONE_V5)
      || response.partition == KAD_PARTITION_OTHER_V5
      || response.partition > KAD_PARTITION_MAX_V5
      || (response.partition && kad_lto_partition
	  && response.partition != kad_lto_partition)
      || !kad_guard_valid (response.guard))
    {
      error_at (
	  UNKNOWN_LOCATION,
	  "controlled compiler input rejected (%d): %s; recompile from source",
	  (int)status, file);
      return false;
    }
  kad_guard = response.guard;
  kad_lto_validated = true;
  if (response.partition)
    kad_lto_partition = response.partition;
  kad_lto_keep_native_partition
      |= (response.origin.restrictions & KAD_OE_LTO_KEEP_NATIVE_PARTITION_V4)
	 != 0;
  return true;
}

void
kad_frontend_note_ordinary_lto ()
{
  /* An ordinary TU has no KAD partition provenance.  Keep the native
     intersection without inspecting or reconstructing its old options.  */
  kad_lto_keep_native_partition = true;
}

void
kad_frontend_apply_lto_defaults ()
{
  if (kad_lto_validated && !flag_ltrans
      && !kad_main_has_protected_definition ())
    fatal_error (
	UNKNOWN_LOCATION,
	"controlled LTO input requires a protected IR main; "
	"recompile the main source");
  /* The caller has finished all input validation.  An explicit final-link
     partition wins; do not mark an automatic default as an explicit option.  */
  if (flag_wpa && kad_lto_partition && !kad_lto_keep_native_partition
      && !OPTION_SET_P (flag_lto_partition))
    switch (kad_lto_partition)
      {
      case KAD_PARTITION_ONE_V5:
	kad_write_partition (LTO_PARTITION_ONE);
	break;
      case KAD_PARTITION_BALANCED_V5:
	kad_write_partition (LTO_PARTITION_BALANCED);
	break;
      case KAD_PARTITION_1TO1_V5:
	kad_write_partition (LTO_PARTITION_1TO1);
	break;
      case KAD_PARTITION_MAX_V5:
	kad_write_partition (LTO_PARTITION_MAX);
	break;
      default:
	gcc_unreachable ();
      }
}

bool
kad_frontend_lto_validated ()
{
  return kad_lto_validated;
}

/* A native whole-program option cannot select only some of the functions
   participating in its pass.  Restore an automatic producer default only
   when the current functions unanimously retain it.  This is an execution
   constraint, not a component policy or a change to the native algorithm.
   A final explicit option always keeps the native global semantics.  */
int
kad_enter_pass (const opt_pass *pass)
{
  if (pass->type != SIMPLE_IPA_PASS || !pass->name
      || strcmp (pass->name, "array-load-inline") || optimize < 3
      || OPTION_SET_P (flag_ipa_array_load_inline))
    return -1;
  const unsigned action
      = kad_oe_option_action_v12 (KAD_IPA_ARRAY_LOAD_INLINE_V12);
  bool selected = !in_lto_p && (kad_native_selected & action);
  if (in_lto_p && kad_lto_validated)
    {
      cgraph_node *node;
      FOR_EACH_DEFINED_FUNCTION (node)
      {
	kad_lto_origin origin;
	if (kad_lto_read_origin (node->decl, &origin) == KAD_LTO_VALID
	    && (origin.actions & action))
	  {
	    selected = true;
	    break;
	  }
      }
    }
  if (!selected)
    return -1;
  bool any = false;
  bool allowed = true;
  cgraph_node *node;
  FOR_EACH_DEFINED_FUNCTION (node)
  if (node->real_symbol_p () && node->has_gimple_body_p () && !node->inlined_to)
    {
      any = true;
      if (opt_for_fn (node->decl, optimize) < 3
	  || !opt_for_fn (node->decl, flag_ipa_array_load_inline))
	{
	  allowed = false;
	  break;
	}
    }
  int saved_array = flag_ipa_array_load_inline;
  kad_write_default (OPT_fipa_array_load_inline, any && allowed);
  return saved_array;
}

void
kad_frontend_record_origins ()
{
  const kad_lto_origin *origin = kad_lto_tu_origin ();
  if (!origin || in_lto_p || !kad_selected)
    return;
  cgraph_node *node;
  FOR_EACH_DEFINED_FUNCTION (node)
  if (!kad_lto_write_origin (node->decl, *origin))
    error_at (DECL_SOURCE_LOCATION (node->decl),
	      "cannot record controlled compiler function origin");
}

/* Record function names only after their native metadata has been emitted.
   Preserve their original scope across relocatable links. */
static unsigned kad_visible_main;
static std::set<std::string> kad_metadata_names;
void
kad_frontend_record_bolt_origin (unsigned visible_main)
{
  kad_visible_main = visible_main;
}
void
kad_frontend_note_bolt_function (const char *name)
{
  if (kad_bolt_selected && !in_lto_p)
    kad_metadata_names.insert (name);
}
void
kad_frontend_finish_bolt_origin (FILE *output)
{
  if (!kad_bolt_selected || in_lto_p || seen_error ())
    return;
  KadOeBoltOriginFnV8 encode = kad_function_pointer<KadOeBoltOriginFnV8> (
      kad_symbol ("kad_oe_bolt_origin_v8", true));
  if (!encode)
    return;
  KadOeBoltOriginV8 origin = {};
  origin.size = sizeof origin;
  origin.abi_version = 8;
  int status = encode (kad_visible_main, &origin);
  if (status || origin.size != sizeof origin || origin.abi_version != 8)
    {
      error ("optional native source rejected (%d)", status);
      return;
    }
  std::string scope;
  for (const auto &name : kad_metadata_names)
    {
      scope += name;
      scope += '\0';
    }
  if (scope.size () > 64 * 1024 * 1024
      || kad_metadata_names.size () > UINT32_MAX)
    {
      error ("optional native metadata exceeds its bound");
      return;
    }
  origin.scope_count = kad_metadata_names.size ();
  origin.scope_bytes = scope.size ();
  fprintf (output, ".pushsection .kad.source.8,\"e\",%%progbits\n");
  const auto emit = [output] (const unsigned char *bytes, size_t size)
  {
    for (size_t i = 0; i < size; ++i)
      {
	if (!(i % 16))
	  fprintf (output, ".byte ");
	fprintf (output, "%u%s", bytes[i],
		 i % 16 == 15 || i + 1 == size ? "\n" : ",");
      }
  };
  emit ((const unsigned char *)&origin, sizeof origin);
  emit ((const unsigned char *)scope.data (), scope.size ());
  fprintf (output, ".popsection\n");
}

void
kad_frontend_initialize ()
{
  if (!kad_install_valid_generation (flag_kad_generation))
    {
      error ("invalid installed component generation");
      return;
    }
  /* Register before the off check.  Actual ordinary LTO inputs do not invoke
     this callback or load Core; known controlled input always invokes it.
     process_options runs before the language init hook sets in_lto_p.
     Monolithic LTO has neither WPA nor LTRANS flags at this point.  */
  if (in_lto_p || flag_ltrans || flag_wpa
      || !strcmp (lang_hooks.name, "GNU GIMPLE"))
    {
      kad_lto_set_consumer (kad_consume_origin);
      return;
    }
  if (!oe_native_discovery_supported () && flag_kad_context_fd < 0
      && flag_kad_install_fd < 0 && !flag_kad_generation)
    return;
  if (flag_kad_mode != 0 && flag_kad_context_fd < 0)
    return;
  /* A driver can decline automatic attachment before any option is added.
     Frontends without its reference must not start a new selection on their
     own.  Explicit selection and the LTO consumer above remain available.  */
  if (flag_kad_install_fd < 0 && flag_kad_context_fd < 0 && !flag_kad_generation)
    return;
  KadOeFrontendRequestV3 request = kad_request ();
  if (flag_kad_context_fd < 0
      && (!request.output_allows_auto
	  || (request.language != 0 && request.language != 1
	      && request.language != 3)))
    return;
  /* One additive frontend capability reports all option origins, with or
     without a parent-driver context.  Legacy ABI layouts stay unchanged.  */
  if (!kad_component (flag_kad_context_fd >= 0))
    return;
  KadOeFrontendApiV1 api = kad_function_pointer<KadOeFrontendApiV1> (
      kad_symbol ("kad_oe_frontend_api_v1", false));
  KadOeFrontendV12 decide
      = api ? NULL
	    : kad_function_pointer<KadOeFrontendV12> (
		  kad_symbol ("kad_oe_frontend_v12", flag_kad_context_fd >= 0));
  if (!api && !decide)
    return;
  KadOeFrontendRequestV7 context_request = {};
  context_request.size = sizeof context_request;
  context_request.abi_version = 7;
  context_request.context_fd = flag_kad_context_fd;
  context_request.frontend_phase = flag_preprocess_only ? 1
				   : flag_syntax_only	? 2
							: 0;
  context_request.frontend = request;
  context_request.gimple_ifcvt_value = flag_if_conversion_gimple;
  context_request.gimple_ifcvt_origin = kad_gimple_ifcvt_origin ();
  kad_bolt_facts (context_request);
  KadOeFrontendResponseV12 response = {};
  response.size = sizeof response;
  response.abi_version = 12;
  KadOeFrontendRequestV8 extended = {};
  extended.size = sizeof extended;
  extended.abi_version = 8;
  extended.native_bolt_custom = kad_bolt_custom_requested ();
  extended.frontend = { sizeof (KadOeFrontendRequestV6),
			6,
			flag_kad_context_fd,
			context_request.frontend_phase,
			0,
			request,
			context_request.gimple_ifcvt_value,
			context_request.gimple_ifcvt_origin };
  extended.native_lto = context_request.native_lto;
  const KadOeNativeOptionV7 *fields[]
      = { &context_request.auto_bolt,	 &context_request.function_sections,
	  &context_request.ipa_ra,	 &context_request.align_jumps,
	  &context_request.align_labels, &context_request.align_loops };
  for (unsigned i = 0; i < KAD_OPTIONS_V8; ++i)
    extended.options[i] = { fields[i]->value, fields[i]->origin,
			    fields[i]->function_allows_change };
  KadOeFrontendRequestV12 full = {};
  full.size = sizeof full;
  full.abi_version = 12;
  full.original = extended;
  kad_native_facts (full.options);
  auto_vec<KadOeScalarV1> scalar_facts;
  KadOeFrontendResponseApiV1 api_response = {};
  int status;
  if (api)
    {
      KadOeNativeInputsV1 query = kad_function_pointer<KadOeNativeInputsV1> (
	  kad_symbol ("kad_oe_native_inputs_v1", false));
      kad_function_scalar_inputs
	= kad_needs_native_scalars (query, KAD_OE_FRONTEND_SCALARS_V1);
      if (kad_function_scalar_inputs)
	kad_collect_scalar_facts (&global_options, &global_options_set,
				  scalar_facts, kad_inline_limit_explicit (),
				  kad_cfgo_parameter_bundle ());
      if (scalar_facts.length () > KAD_OE_SCALARS_MAX_V1)
	{
	  error ("native compiler capability limit exceeded");
	  return;
	}
      KadOeFrontendRequestApiV1 api_request
	  = { sizeof api_request,      KAD_OE_API_V1,	       full,
	      scalar_facts.address (), scalar_facts.length (), 0 };
      api_response.size = sizeof api_response;
      api_response.abi_version = KAD_OE_API_V1;
      status = api (&api_request, &api_response);
      response = api_response.original;
      if (api_response.size != sizeof api_response
	  || api_response.abi_version != KAD_OE_API_V1
	  || !kad_prepare_scalar_actions (api_response, scalar_facts))
	status = 21;
    }
  else
    status = decide (&full, &response);
  const unsigned execution = api_response.execution_flags;
  if (status || response.size != sizeof response || response.abi_version != 12
      || !kad_oe_frontend_values_valid_v12 (&response)
      || response.main_obligation != ((response.selected | execution) != 0))
    {
      error_at (UNKNOWN_LOCATION, "optional compiler invocation rejected (%d)",
		status);
      return;
    }
  unsigned selected = response.selected | execution;
  unsigned main_obligation = response.main_obligation;
  const KadGuardTextV1 *guard = response.guard;
  if (selected && request.lto)
    {
      const KadOeLtoOriginV4 &p = response.origin;
      kad_lto_origin origin
	  = { p.tcid,	      p.combination,	p.recipe, p.scenarios,
	      p.prepare,      p.generate,	p.use,	  p.actions,
	      p.restrictions, p.main_obligation };
      if (p.actions != selected || p.main_obligation != main_obligation
	  || (kad_install_customer ()
	      && !kad_customer_origin_compatible (origin))
	  || !kad_lto_set_tu_origin (origin))
	{
	  error_at (UNKNOWN_LOCATION, "invalid controlled compiler origin");
	  return;
	}
    }
  if (!selected)
    return;
  if (!main_obligation || !kad_guard_valid (guard)
      || !kad_frontend_origins_valid (full, response, selected))
    {
      error_at (UNKNOWN_LOCATION,
		"invalid optional compiler component action or guard");
      return;
    }
  if (api)
    {
      /* The optional V2 symbol, not an unchanged record version, negotiates
	 the extra retained scalar bits.  Old components remain usable.  */
      kad_scalar_function_filter = kad_function_pointer<KadOeFunctionApiV1> (
	  kad_symbol ("kad_oe_function_api_v2", false));
      kad_legacy_function_capable = kad_scalar_function_filter != NULL;
      if (!kad_scalar_function_filter)
	kad_scalar_function_filter = kad_function_pointer<KadOeFunctionApiV1> (
	    kad_symbol ("kad_oe_function_api_v1", true));
      if (!kad_scalar_function_filter)
	return;
    }
  kad_native_selected = selected & kad_oe_option_capabilities_v12 ();
  kad_legacy_selected
      = selected
	& (KAD_COMPARISONS_ACTION_V12 | KAD_REGISTER_RENAMING_ACTION_V12);
  if (kad_function_actions () && !api)
    {
      kad_native_function_filter = kad_function_pointer<KadOeFunctionV12> (
	  kad_symbol ("kad_oe_function_v12", true));
      if (!kad_native_function_filter)
	return;
    }
  if (selected & KAD_GIMPLE_IFCVT_ACTION_V12)
    {
      kad_function_filter = kad_function_pointer<KadOeFunctionV6> (
	  kad_symbol ("kad_oe_function_v6", true));
      if (!kad_function_filter)
	return;
    }
  if (selected & KAD_OE_AUTOMATIC_BOLT_V7)
    {
      kad_bolt_filter = kad_function_pointer<KadOeBoltFunctionV7> (
	  kad_symbol ("kad_oe_bolt_function_v7", true));
      if (!kad_bolt_filter)
	return;
    }
  /* The entire response and all required callbacks have passed validation.
     Only now may native option state change.  */
  kad_legacy_original[0] = flag_ifcvt_allow_complicated_cmps;
  kad_legacy_original[1] = param_ifcvt_allow_register_renaming;
  kad_legacy_values[0] = response.comparisons_value;
  kad_legacy_values[1] = response.renaming_value;
  if (selected & KAD_COMPARISONS_ACTION_V12)
    kad_write_default (OPT_fifcvt_allow_complicated_cmps, response.comparisons_value);
  if (selected & KAD_REGISTER_RENAMING_ACTION_V12)
    /* Preserve GCC's explicit-set bit: this is an internal default, while
       ordinary option nodes retain the actual value through native LTO.  */
    kad_write_default (OPT__param_ifcvt_allow_register_renaming_, response.renaming_value);
  if (kad_native_selected)
    {
      kad_native_original_alignment = str_align_functions;
      kad_native_alignment_value
	  = xasprintf ("%d", response.options[KAD_ALIGN_FUNCTIONS_V12]);

      for (unsigned i = 0; i < KAD_OPTIONS_V12; ++i)
	kad_native_children (i, false, true);
      for (unsigned i = 0; i < KAD_OPTIONS_V12; ++i)
	{
	  kad_native_original[i] = full.options[i];
	  kad_native_values[i] = response.options[i];
	  if (!(selected & kad_oe_option_action_v12 (i)))
	    continue;
	  kad_native_set (i, kad_native_values[i], kad_native_alignment_value);
	}
    }
  if (selected & KAD_GIMPLE_IFCVT_ACTION_V12)
    {
      kad_gimple_ifcvt_original = flag_if_conversion_gimple;
      kad_gimple_ifcvt_value = response.gimple_ifcvt_value;
      kad_write_default (OPT_fif_conversion_gimple, kad_gimple_ifcvt_value);
    }
  if (selected & KAD_OE_AUTOMATIC_BOLT_V7)
    {
      for (unsigned i = KAD_SECTIONS_V8; i < KAD_OPTIONS_V8; ++i)
	if (response.native_link.selected & (1u << i))
	  {
	    const int value = response.native_link.options[i];
	    const char *alignment
		= i >= KAD_JUMPS_V8
		      ? xstrdup (
			    response.native_link.alignment[i - KAD_JUMPS_V8])
		      : NULL;
	    switch (i)
	      {
	      case KAD_SECTIONS_V8:
		kad_write_default (OPT_ffunction_sections, value);
		break;
	      case KAD_IPA_RA_V8:
		kad_write_default (OPT_fipa_ra, value);
		break;
	      case KAD_JUMPS_V8:
		kad_write_default (OPT_falign_jumps, value, alignment);
		break;
	      case KAD_LABELS_V8:
		kad_write_default (OPT_falign_labels, value, alignment);
		break;
	      case KAD_LOOPS_V8:
		kad_write_default (OPT_falign_loops, value, alignment);
		break;
	      default:
		gcc_unreachable ();
	      }
	  }
      kad_bolt_selected = true;
    }
  kad_guard = guard;
  kad_selected = true;
  for (unsigned i = 0; i < kad_scalar_selected.length (); ++i)
    kad_scalar_set (kad_scalar_selected[i].index,
		    kad_scalar_selected[i].action.value);
}

bool
kad_auto_bolt_selected ()
{
  return kad_bolt_selected;
}

bool
kad_auto_bolt_metadata_allowed (bool profile_available)
{
  if (!kad_bolt_selected || !kad_bolt_filter)
    return false;
  KadOeFrontendRequestV7 facts = {};
  facts.frontend = kad_request ();
  kad_bolt_facts (facts);
  facts.align_jumps.value
      = flag_align_jumps || this_target_flag_state->x_align_jumps.levels[0].log
	|| this_target_flag_state->x_align_jumps.levels[1].log;
  facts.align_labels.value
      = flag_align_labels
	|| this_target_flag_state->x_align_labels.levels[0].log
	|| this_target_flag_state->x_align_labels.levels[1].log;
  facts.align_loops.value
      = flag_align_loops || this_target_flag_state->x_align_loops.levels[0].log
	|| this_target_flag_state->x_align_loops.levels[1].log;
  KadOeBoltFunctionRequestV7 request = { sizeof request,
					 7,
					 unsigned (optimize),
					 unsigned (optimize_size != 0),
					 facts.native_lto,
					 unsigned (profile_available),
					 facts.function_sections,
					 facts.align_jumps,
					 facts.align_labels,
					 facts.align_loops,
					 facts.ipa_ra };
  KadOeBoltFunctionResponseV7 response = { sizeof response, 7, 0 };
  int status = kad_bolt_filter (&request, &response);
  if (status || response.size != sizeof response || response.abi_version != 7
      || (response.retained_actions & ~KAD_OE_AUTOMATIC_BOLT_V7))
    {
      error ("optional function metadata rejected (%d)", status);
      return false;
    }
  return response.retained_actions != 0;
}

/* Query the same approved function subset on both sides of native option
   decoding.  Removing inherited values before decoding lets GCC recompute
   defaults even when a new native default equals an automatic value.  The
   post-decode path only applies retained actions; it never rolls back a
   value which GCC has just recomputed.  Core owns the applicable levels.  */
static void
kad_update_function_options (bool restore_inherited)
{
  if (kad_native_function_filter || kad_scalar_function_filter)
    {
      KadOeFunctionRequestV12 request = {};
      request.size = sizeof request;
      request.abi_version = 12;
      request.optimization = optimize;
      request.size_mode = optimize_size != 0;
      kad_native_facts (request.options);
      KadOeFunctionResponseV12 response = { sizeof response, 12, 0 };
      int status;
      if (kad_scalar_function_filter)
	{
	  auto_vec<KadOeScalarV1> scalar_facts;
	  if (kad_function_scalar_inputs || kad_scalar_selected.length ())
	    kad_collect_scalar_facts (&global_options, &global_options_set,
				      scalar_facts, kad_inline_limit_explicit (),
				      kad_cfgo_parameter_bundle ());
	  if (scalar_facts.length () > KAD_OE_SCALARS_MAX_V1)
	    {
	      error ("native compiler capability limit exceeded");
	      return;
	    }
	  KadOeFunctionRequestApiV1 api_request
	      = { sizeof api_request,	   KAD_OE_API_V1,	   request,
		  scalar_facts.address (), scalar_facts.length (), 0 };
	  KadOeFunctionResponseApiV1 api_response = {};
	  api_response.size = sizeof api_response;
	  api_response.abi_version = KAD_OE_API_V1;
	  status = kad_scalar_function_filter (&api_request, &api_response);
	  response = api_response.original;
	  if (!status
	      && (response.size != sizeof response || response.abi_version != 12
		  || (response.retained_actions
		      & ~kad_function_response_actions ())))
	    status = 21;
	  if (!status
	      && !kad_apply_scalar_function (api_response, scalar_facts,
					     restore_inherited))
	    status = 21;
	}
      else
	status = kad_native_function_filter (&request, &response);
      if (status || response.size != sizeof response
	  || response.abi_version != 12
	  || (response.retained_actions & ~kad_function_response_actions ()))
	{
	  error ("optional native function options rejected (%d)", status);
	  return;
	}
      /* Remove inherited automatic scalar values before native decoding.
	 Only the component may reselect them afterwards; direct options and
	 attributes keep their explicit-set bits authoritative.  */
      const unsigned legacy_ids[] = { OPT_fifcvt_allow_complicated_cmps,
                                      OPT__param_ifcvt_allow_register_renaming_ };
      int *legacy_fields[] = { &flag_ifcvt_allow_complicated_cmps,
			       &param_ifcvt_allow_register_renaming };
      const bool legacy_explicit[]
	  = { OPTION_SET_P (flag_ifcvt_allow_complicated_cmps) != 0,
	      OPTION_SET_P (param_ifcvt_allow_register_renaming) != 0 };
      const unsigned legacy_actions[]
	  = { KAD_COMPARISONS_ACTION_V12, KAD_REGISTER_RENAMING_ACTION_V12 };
      for (unsigned i = 0; i < 2; ++i)
	if ((kad_legacy_selected & legacy_actions[i]) && !legacy_explicit[i])
	  {
	    if (restore_inherited && *legacy_fields[i] == kad_legacy_values[i])
	      kad_write_default (legacy_ids[i], kad_legacy_original[i]);
	    else if (!restore_inherited
		     && (response.retained_actions & legacy_actions[i]))
	      kad_write_default (legacy_ids[i], kad_legacy_values[i]);
	  }
      for (unsigned i = 0; i < KAD_OPTIONS_V12; ++i)
	{
	  /* Section flags are native TU/link-global settings, not accepted
	     by optimize attributes and not restored per function.  */
	  if (i == KAD_FUNCTION_SECTIONS_V12 || i == KAD_DATA_SECTIONS_V12
	      || !(kad_native_selected & kad_oe_option_action_v12 (i))
	      || request.options[i].origin != KAD_OE_DEFAULT_V3)
	    continue;
	  if (!(response.retained_actions & kad_oe_option_action_v12 (i)))
	    continue;
	  if (!restore_inherited)
	    kad_native_set (i, kad_native_values[i],
			    kad_native_alignment_value);
	  else if (request.options[i].value == kad_native_values[i])
	    {
	      kad_native_set (i, kad_native_original[i].value,
			      kad_native_original_alignment);
	      kad_native_children (i, false);
	    }
	}
    }
  if (!kad_function_filter || kad_gimple_ifcvt_origin () != KAD_OE_DEFAULT_V3)
    return;
  KadOeFunctionRequestV6 request = { sizeof request,
				     6,
				     unsigned (optimize),
				     unsigned (optimize_size != 0),
				     flag_if_conversion_gimple,
				     KAD_OE_DEFAULT_V3 };
  KadOeFunctionResponseV6 response = { sizeof response, 6, 0 };
  int status = kad_function_filter (&request, &response);
  if (status || response.size != sizeof response || response.abi_version != 6
      || (response.retained_actions & ~KAD_GIMPLE_IFCVT_ACTION_V12))
    {
      error_at (UNKNOWN_LOCATION, "optional function options rejected (%d)",
		status);
      return;
    }
  if (response.retained_actions & KAD_GIMPLE_IFCVT_ACTION_V12)
    {
      if (!restore_inherited)
	kad_write_default (OPT_fif_conversion_gimple, kad_gimple_ifcvt_value);
      else if (flag_if_conversion_gimple == kad_gimple_ifcvt_value)
	kad_write_default (OPT_fif_conversion_gimple, kad_gimple_ifcvt_original);
    }
}

void
kad_prepare_function_options ()
{
  kad_update_function_options (true);
}

void
kad_adjust_function_options ()
{
  kad_update_function_options (false);
}
