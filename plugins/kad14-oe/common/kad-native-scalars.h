/* Native scalar facts and automatically enumerated execution capabilities.
   SPDX-License-Identifier: GPL-3.0-or-later  */
#ifndef GCC_KAD_NATIVE_SCALARS_H
#define GCC_KAD_NATIVE_SCALARS_H
#include "kad-product-abi.h"
extern bool kad_native_leaf_option (unsigned);

static inline bool
kad_needs_native_scalars (KadOeNativeInputsV1 query, unsigned role)
{
  return !query || (query () & role) != 0;
}


/* Inlining and IPA cost parameters that accept a component-supplied value.
   Return the upper bound for these parameters. Other parameters are read-only. */
static inline bool
kad_native_parameter_range (const char *key, int *maximum)
{
  static const char *const budgets[]
      = { "--param=early-inlining-insns=",
	  "--param=max-inline-insns-auto=",
	  "--param=inline-unit-growth=",
	  "--param=max-inline-insns-single=",
	  "--param=max-inline-insns-small=",
	  "--param=max-inline-insns-size=",
	  "--param=max-inline-insns-recursive=",
	  "--param=max-inline-insns-recursive-auto=",
	  "--param=large-function-insns=",
	  "--param=large-function-growth=",
	  "--param=large-unit-insns=",
	  "--param=ipa-cp-eval-threshold=",
	  "--param=ipa-cp-unit-growth=",
	  "--param=ipa-cp-large-unit-insns=" };
  for (unsigned i = 0; i < sizeof budgets / sizeof budgets[0]; ++i)
    if (!strcmp (key, budgets[i]))
      {
	*maximum = 65536;
	return true;
      }
  return false;
}

/* Use GCC's saved option metadata for storage and ranges. Write access
   also requires an explicitly supported option or cost parameter. */
static inline bool
kad_scalar_description (unsigned index, KadOeScalarV1 *out)
{
  const cl_option &o = cl_options[index];
  if (o.cl_disabled || o.alias_target != N_OPTS || o.var_type != CLVC_INTEGER
      || o.cl_host_wide_int || o.flag_var_offset == (unsigned short)-1
      || !(o.flags & (CL_OPTIMIZATION | CL_PARAMS)) || !(o.flags & CL_COMMON)
      || !o.opt_text || strlen (o.opt_text) >= KAD_OE_KEY_BYTES_V1)
    return false;
  memset (out, 0, sizeof *out);
  strcpy (out->key, o.opt_text);
  out->type = KAD_OE_INT32_V1;
  out->capabilities = KAD_OE_READ_V1;
  out->minimum = o.range_min >= 0 ? o.range_min : o.cl_uinteger ? 0 : INT_MIN;
  out->maximum = o.range_max >= 0 ? o.range_max : INT_MAX;
  const bool leaf = kad_native_leaf_option (index);
  int maximum;
  const bool parameter = (o.flags & (CL_OPTIMIZATION | CL_PARAMS))
			     == (CL_OPTIMIZATION | CL_PARAMS)
			 && o.cl_uinteger
			 && kad_native_parameter_range (o.opt_text, &maximum);
  if (parameter || leaf)
    out->capabilities
	|= KAD_OE_WRITE_V1 | KAD_OE_FUNCTION_V1 | KAD_OE_NATIVE_LTO_V1;
  if (parameter && out->maximum > maximum)
    out->maximum = maximum;
  if (leaf)
    {
      out->minimum = 0;
      out->maximum = 1;
    }
  return true;
}

static inline void
kad_collect_scalar_facts (gcc_options *options, gcc_options *explicit_options,
			  auto_vec<KadOeScalarV1> &records,
			  bool inline_limit_explicit = false,
			  bool cfgo_parameter_bundle = false)
{
  for (unsigned index = 0; index < cl_options_count; ++index)
    {
      KadOeScalarV1 item;
      if (!kad_scalar_description (index, &item))
	continue;
      item.value = *(const int *)option_flag_var (index, options);
      item.origin = *(const int *)option_flag_var (index, explicit_options)
			? KAD_OE_EXPLICIT_V3
			: KAD_OE_DEFAULT_V3;
      /* These parameter fields are already represented by the compatibility
	 executor and must not receive two independent automatic proposals.  */
      void *field = option_flag_var (index, options);
      if (inline_limit_explicit
	  && (field == &options->x_param_max_inline_insns_auto
	      || field == &options->x_param_max_inline_insns_single))
	item.origin = KAD_OE_EXPLICIT_V3;
      /* Native composite options supply these parameter defaults without
	 setting their direct explicit bits.  Preserve the native source, not
	 an automatic policy decision; direct parameters remain authoritative.
       */
      if (item.origin == KAD_OE_DEFAULT_V3
	  && ((options->x_flag_conserve_stack
	       && (field == &options->x_param_large_stack_frame
		   || field == &options->x_param_stack_frame_growth))
	      || ((options->x_flag_sanitize & SANITIZE_KERNEL_ADDRESS)
		  && (field
			  == &options
			->x_param_asan_instrumentation_with_call_threshold
		      || field == &options->x_param_asan_globals
		      || field == &options->x_param_asan_stack
		      || field == &options->x_param_asan_protect_allocas
		      || field == &options->x_param_asan_use_after_return))
	      || ((options->x_flag_sanitize & SANITIZE_KERNEL_HWADDRESS)
		  && (field == &options->x_param_hwasan_instrument_stack
		      || field == &options->x_param_hwasan_random_frame_tag
		      || field == &options->x_param_hwasan_instrument_allocas))
	      || (cfgo_parameter_bundle
		  && (field == &options->x_param_max_inline_insns_auto
		      || field == &options->x_param_inline_unit_growth
		      || field
			     == &options
				     ->x_param_max_inline_recursive_depth_auto
		      || field == &options->x_param_max_inline_insns_recursive
		      || field
			     == &options
				     ->x_param_max_inline_insns_recursive_auto
		      || field == &options->x_param_early_inlining_insns
		      || field == &options->x_param_early_inliner_max_iterations
		      || field == &options->x_param_max_inline_insns_single
		      || field == &options->x_param_large_function_insns
		      || field == &options->x_param_large_function_growth
		      || field == &options->x_param_large_unit_insns
		      || field == &options->x_param_ipa_cp_eval_threshold
		      || field == &options->x_param_ipa_cp_loop_hint_bonus
		      || field == &options->x_param_ipa_cp_max_recursive_depth
		      || field
			     == &options
				     ->x_param_ipa_cp_min_recursive_probability
		      || field == &options->x_param_ipa_cp_recursive_freq_factor
		      || field == &options->x_param_ipa_cp_recursion_penalty
		      || field == &options->x_param_ipa_cp_single_call_penalty
		      || field == &options->x_param_ipa_cp_unit_growth
		      || field == &options->x_param_ipa_cp_large_unit_insns
		      || field == &options->x_param_ipa_cp_value_list_size
		      || field
			     == &options->x_param_ipa_cp_profile_count_base))))
	item.origin = KAD_OE_BUNDLE_V3;
      if (field == &options->x_param_early_inlining_insns
	  || field == &options->x_param_max_inline_insns_auto
	  || field == &options->x_param_inline_unit_growth
	  || field == &options->x_param_ifcvt_allow_register_renaming)
	item.capabilities &= ~KAD_OE_WRITE_V1;
      /* The compatibility executor owns these existing native fields.  The
	 generic path must never compete with its TU/function restoration.  */
      if (field == &options->x_flag_tree_loop_invariant_split
	  || field == &options->x_flag_ipa_array_load_inline
	  || field == &options->x_flag_tree_constant_byte_range
	  || field == &options->x_flag_tree_immutable_loop_specialization
	  || field == &options->x_flag_ipa_value_specialization
	  || field == &options->x_flag_tree_static_byte_cfg
	  || field == &options->x_flag_tree_bitset_store_coalescing
	  || field == &options->x_flag_tree_phiprop_disjoint_stores
	  || field == &options->x_flag_tree_replacement_index_prefetch)
	item.capabilities &= ~KAD_OE_WRITE_V1;
      records.safe_push (item);
    }
}

static inline void
kad_collect_driver_scalar (const cl_decoded_option &decoded,
			   auto_vec<KadOeScalarV1> &records)
{
  if (decoded.errors || decoded.opt_index >= cl_options_count)
    return;
  KadOeScalarV1 item;
  if (!kad_scalar_description (decoded.opt_index, &item)
      || decoded.value < INT_MIN || decoded.value > INT_MAX)
    return;
  item.capabilities = KAD_OE_READ_V1;
  item.origin = KAD_OE_EXPLICIT_V3;
  item.value = decoded.value;
  for (unsigned i = 0; i < records.length (); ++i)
    if (!strcmp (records[i].key, item.key))
      {
	records[i] = item;
	return;
      }
  records.safe_push (item);
}
#endif
