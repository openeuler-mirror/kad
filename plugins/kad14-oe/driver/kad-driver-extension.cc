/* GCC-matched native driver facts and bounded decisions.
   SPDX-License-Identifier: GPL-3.0-or-later  */
#include "config.h"
#include "system.h"
#include "coretypes.h"
#include "tm.h"
#include "flags.h"
#include "opts.h"
#include "diagnostic.h"
#include "kad-driver.h"
#include "kad-install.h"
#include "kad-native-scalars.h"
#include "oe-compiler-extension.h"
#include "oe-extension-layout.h"

extern "C" { int plugin_is_GPL_compatible; }

bool
kad_driver_decide_v12 (const KadOeDriverRequestV12 &request,
		       KadOeDriverResponseV12 *response,
		       const KadOeScalarV1 *scalars, unsigned scalar_count)
{
  if (!kad_install_active ())
    return true;
#if defined (__linux__) && defined (ENABLE_PLUGIN)
  KadOeDriverApiV1 api = kad_function_pointer<KadOeDriverApiV1> (
      kad_install_symbol ("kad_oe_driver_api_v1", false));
  KadOeDriverV12 decide
      = api ? NULL
	    : kad_function_pointer<KadOeDriverV12> (
		  kad_install_symbol ("kad_oe_driver_v12", false));
  /* An older optional component grants no new capability.  Controlled inputs
     still use mandatory consumer/context validation, with no ABI downgrade.  */
  if (!api && !decide)
    return true;
  KadOeDriverRequestApiV1 full
      = { sizeof full, KAD_OE_API_V1, request, scalars, scalar_count, 0 };
  const int status = api ? api (&full, response) : decide (&request, response);
  if (status || !kad_driver_response_valid_p (request, *response))
    {
      error ("optional native invocation rejected (%d)", status);
      return false;
    }
  return true;
#else
  (void)request;
  (void)response;
  (void)scalars;
  (void)scalar_count;
  return true;
#endif
}


extern "C" bool
kad14_oe_driver_extension_v1 (const oe_extension_layout *host,
                              const oe_driver_facts *facts,
                              oe_driver_plan *plan)
{
  const oe_extension_layout expected = OE_EXTENSION_LAYOUT (oe_driver_facts);
  if (memcmp (&expected, host, sizeof expected))
    return false;
  const cl_decoded_option *options = facts->options;
  unsigned count = facts->count;
  KadOeDriverRequestV5 r = {};
  r.size = sizeof r;
  r.abi_version = 5;
  r.output_kind = facts->output;
  r.language_mask = facts->languages;
  r.lto_intent = r.fat_lto_intent = -1;
  r.plugin_supported = facts->has_lto_plugin;
  bool target_lp64 = POINTER_SIZE == 64 && LONG_TYPE_SIZE == 64;
  bool target_little = !BYTES_BIG_ENDIAN;
  bool syntax_only = false, coverage_driver = false, pg_driver = false;
  bool pgo_generate = false, bolt_custom = false, bolt_explicit = false,
       optimization_explicit = false;

  struct gcc_options observed, observed_set;
  init_options_struct (&observed, &observed_set);

  bool collect_scalars = false;
#if defined (__linux__) && defined (ENABLE_PLUGIN)
  if (kad_install_active ())
    {
      KadOeNativeInputsV1 query = kad_function_pointer<KadOeNativeInputsV1> (
	  kad_install_symbol ("kad_oe_native_inputs_v1", false));
      collect_scalars = kad_needs_native_scalars (query, KAD_OE_DRIVER_SCALARS_V1);
    }
#endif
  auto_vec<KadOeScalarV1> scalar_requests;
  for (unsigned i = 1; i < count; ++i)
    {
      const cl_decoded_option &o = options[i];
      if (collect_scalars)
	kad_collect_driver_scalar (o, scalar_requests);
      if (o.opt_index == OPT_fbolt_option_ || o.opt_index == OPT_fbolt_target_)
	bolt_custom = true;
      if (o.opt_index == OPT_fauto_bolt || o.opt_index == OPT_fauto_bolt_)
	bolt_explicit = true;
      if (o.opt_index == OPT_O || o.opt_index == OPT_Ofast
	  || o.opt_index == OPT_Os || o.opt_index == OPT_Oz
	  || o.opt_index == OPT_Og)
	optimization_explicit = true;
      /* Reuse the native common feedback handlers on an isolated option
	 snapshot.  Driver globals intentionally did not consume these
	 frontend options, and hand-copying bundle lists would drift.  */
      switch (o.opt_index)
	{
	case OPT_fprofile_generate:
	case OPT_fprofile_generate_:
	case OPT_fprofile_use:
	case OPT_fprofile_use_:
	case OPT_fcfgo_profile_generate:
	case OPT_fcfgo_profile_generate_:
	case OPT_fcfgo_profile_use:
	case OPT_fcfgo_profile_use_:
	case OPT_fcfgo_csprofile_generate:
	case OPT_fcfgo_csprofile_generate_:
	case OPT_fcfgo_csprofile_use:
	case OPT_fcfgo_csprofile_use_:
	case OPT_fauto_profile:
	case OPT_fauto_profile_:
	case OPT_fauto_bolt:
	case OPT_fauto_bolt_:
	case OPT_fbolt_use:
	case OPT_fbolt_use_:
	case OPT_fprofile_arcs:
	case OPT_fprofile_values:
	case OPT_fbranch_probabilities:
	case OPT_ftest_coverage:
	case OPT_fcondition_coverage:
	case OPT_fsanitize_coverage_:
	case OPT_p:
	case OPT_fpic:
	case OPT_fPIC:
	case OPT_fpie:
	case OPT_fPIE:
	case OPT_fhardened:
	case OPT_flive_patching_:
	case OPT_fpatchable_function_entry_:
	case OPT_ffunction_sections:
	case OPT_fipa_ra:
	case OPT_falign_jumps:
	case OPT_falign_jumps_:
	case OPT_falign_labels:
	case OPT_falign_labels_:
	case OPT_falign_loops:
	case OPT_falign_loops_:
	  if (!o.errors)
	    {
	      set_option (&observed, &observed_set, o.opt_index, o.value, o.arg,
			  DK_UNSPECIFIED, UNKNOWN_LOCATION, NULL, o.mask);
	      common_handle_option (&observed, &observed_set, &o, CL_COMMON,
				    DK_UNSPECIFIED, UNKNOWN_LOCATION,
				    facts->handlers, global_dc, NULL);
	    }
	  break;
	default:
	  break;
	}
      switch (o.opt_index)
	{
	case OPT_O:
	  {
	    int level = o.arg && *o.arg ? integral_argument (o.arg) : 1;
	    /* Match the native unsigned-byte optimization level.  Invalid
	       spellings still reach GCC's own normal diagnostic.  */
	    r.optimization = level < 0 ? 255 : MIN (level, 255);
	    r.size_mode = 0;
	    break;
	  }
	case OPT_Ofast:
	  r.optimization = 3;
	  r.size_mode = 0;
	  break;
	case OPT_Os:
	case OPT_Oz:
	  r.optimization = 2;
	  r.size_mode = 1;
	  break;
	case OPT_Og:
	  r.optimization = 1;
	  r.size_mode = 0;
	  break;
	case OPT_flto:
	  r.lto_intent = o.value != 0;
	  break;
	case OPT_flto_:
	  r.lto_intent = 1;
	  break;
	case OPT_ffat_lto_objects:
	  r.fat_lto_intent = o.value != 0;
	  break;
	case OPT_flto_partition_:
	  switch (o.value)
	    {
	    case LTO_PARTITION_ONE:
	      r.partition = KAD_PARTITION_ONE_V5;
	      break;
	    case LTO_PARTITION_BALANCED:
	      r.partition = KAD_PARTITION_BALANCED_V5;
	      break;
	    case LTO_PARTITION_NONE:
	      r.partition = KAD_PARTITION_NONE_V5;
	      break;
	    case LTO_PARTITION_1TO1:
	      r.partition = KAD_PARTITION_1TO1_V5;
	      break;
	    case LTO_PARTITION_MAX:
	      r.partition = KAD_PARTITION_MAX_V5;
	      break;
	    default:
	      r.partition = KAD_PARTITION_OTHER_V5;
	      break;
	    }
	  break;
	case OPT_fuse_linker_plugin:
	  r.no_use_linker_plugin = !o.value;
	  break;
	case OPT_fprofile_generate:
	case OPT_fprofile_generate_:
	  pgo_generate = o.value != 0;
	  break;
	case OPT_coverage:
	  coverage_driver = true;
	  break;
	case OPT_pg:
	  pg_driver = true;
	  break;
	case OPT_fsyntax_only:
	  syntax_only = o.value != 0;
	  break;
#if defined (AARCH64_ABI_DEFAULT)
	case OPT_mabi_:
	  target_lp64 = o.arg && !strcmp (o.arg, "lp64");
	  break;
	case OPT_mbig_endian:
	  target_little = false;
	  break;
	case OPT_mlittle_endian:
	  target_little = true;
	  break;
#elif defined (TARGET_64BIT) && defined (TARGET_X32)
	case OPT_m32:
	case OPT_mx32:
	  target_lp64 = false;
	  break;
	case OPT_m64:
	  target_lp64 = true;
	  break;
#endif
	default:
	  break;
	}
    }
  /* The native decoder prunes the PIC/PIE negative-option chain.  Finish
     its two native fields exactly as opts.cc does, without applying any
     optimization or platform policy to the driver state.  */
  if (observed.x_flag_pie == -1)
    observed.x_flag_pie
	= observed.x_flag_pic == -1
	      ? (observed.x_flag_hardened ? 2 : DEFAULT_FLAG_PIE)
	      : 0;
  if (observed.x_flag_pie)
    observed.x_flag_pic = observed.x_flag_pie;
  else if (observed.x_flag_pic == -1)
    observed.x_flag_pic = 0;
  r.pic_mode = observed.x_flag_pic;
  r.pie_mode = observed.x_flag_pie;
  r.native_lp64_le = target_lp64 && target_little && sizeof (void *) == 8;
  if (pgo_generate
      && (observed.x_profile_arc_flag || observed.x_flag_profile_values))
    r.generate |= 1;
  if (observed.x_flag_cfgo_profile_generate)
    r.generate |= 2;
  if (observed.x_flag_csprofile_generate)
    r.generate |= 4;
  if (observed.x_flag_profile_use)
    r.use |= 1;
  if (observed.x_flag_cfgo_profile_use)
    r.use |= 2;
  if (observed.x_flag_csprofile_use)
    r.use |= 4;
  if (observed.x_flag_auto_profile)
    r.use |= 8;
  if (observed.x_flag_bolt_use)
    r.use |= 16;
  if (observed.x_flag_auto_bolt)
    r.prepare |= 16;
  if (observed.x_flag_branch_probabilities && !r.use)
    r.use |= 32;
  r.standalone_arcs_or_values
      = !r.generate
	&& ((observed.x_profile_arc_flag
	     && (!r.use || observed_set.x_profile_arc_flag))
	    || (observed.x_flag_profile_values
		&& (!r.use || observed_set.x_flag_profile_values)));
  r.coverage = coverage_driver || observed.x_flag_test_coverage
	       || observed.x_condition_coverage_flag
	       || observed.x_flag_sanitize_coverage;
  r.unknown_profiling = pg_driver || observed.x_profile_flag != 0;
  if (syntax_only)
    r.output_kind = KAD_OUTPUT_SYNTAX_V5;
  KadOeDriverRequestV8 extended = {};
  extended.size = sizeof extended;
  extended.abi_version = 8;
  extended.original = r;
  extended.phase = !r.language_mask ? KAD_LINK_V8
		   : r.output_kind == KAD_OUTPUT_OBJECT_V5
			   || r.output_kind >= KAD_OUTPUT_ASSEMBLY_V5
		       ? KAD_COMPILE_V8
		       : KAD_COMPILE_LINK_V8;
  extended.native_bolt_custom = bolt_custom;
  extended.optimization_explicit = optimization_explicit;
  extended.native_constraints = facts->has_bolt_plugin && !r.unknown_profiling
				&& !observed.x_profile_flag
				&& !observed.x_flag_live_patching
				&& !observed.x_flag_patchable_function_entry;
  const auto native_field = [] (int value, bool explicit_value)
  {
    return KadOeNativeOptionV8{ value != 0, explicit_value ? 1u : 0u, 1 };
  };
  extended.options[KAD_BOLT_V8]
      = native_field (observed.x_flag_auto_bolt, bolt_explicit);
  extended.options[KAD_SECTIONS_V8] = native_field (
      observed.x_flag_function_sections, observed_set.x_flag_function_sections);
  if (observed.x_flag_auto_bolt && !observed_set.x_flag_function_sections)
    extended.options[KAD_SECTIONS_V8].origin = KAD_OE_BUNDLE_V3;
  extended.options[KAD_IPA_RA_V8]
      = native_field (observed.x_flag_ipa_ra, observed_set.x_flag_ipa_ra);
  extended.options[KAD_JUMPS_V8] = native_field (
      observed.x_flag_align_jumps,
      observed_set.x_flag_align_jumps || observed_set.x_str_align_jumps);
  extended.options[KAD_LABELS_V8] = native_field (
      observed.x_flag_align_labels,
      observed_set.x_flag_align_labels || observed_set.x_str_align_labels);
  extended.options[KAD_LOOPS_V8] = native_field (
      observed.x_flag_align_loops,
      observed_set.x_flag_align_loops || observed_set.x_str_align_loops);
  KadOeDriverRequestV12 target_request = {};
  target_request.size = sizeof target_request;
  target_request.abi_version = 12;
  target_request.original = extended;
  if (facts->march
      && strlen (facts->march) < sizeof target_request.march)
    strcpy (target_request.march, facts->march);
  if (facts->mcpu
      && strlen (facts->mcpu) < sizeof target_request.mcpu)
    strcpy (target_request.mcpu, facts->mcpu);
  KadOeDriverResponseV12 response = {};
  response.size = sizeof response;
  response.abi_version = 12;
  if (scalar_requests.length () > KAD_OE_SCALARS_MAX_V1)
    {
      error ("native compiler capability limit exceeded");
      return false;
    }
  bool ok = kad_driver_decide_v12 (target_request, &response,
				   scalar_requests.address (),
				   scalar_requests.length ());
  if (!ok)
    return false;

  auto compatible = [facts] (const char *name) {
    char *path = facts->find_program (name);
    bool ok = facts->compatible_frontend (path);
    free (path);
    return ok;
  };
  if ((r.language_mask && facts->user_specs)
      || ((r.language_mask & 1) && !compatible ("cc1"))
      || ((r.language_mask & 2) && !compatible ("cc1plus"))
      || ((r.language_mask & 8) && !compatible ("f951"))
      || ((facts->lto_frontend || response.lto_argument[0] || r.lto_intent > 0)
	  && !compatible ("lto1")))
    return false;

  if (response.offer_native_link)
    {
      error ("installed component requested unavailable native link capability");
      return false;
    }
  strcpy (plan->lto, response.lto_argument);
  plan->context = response.context_size
    ? kad_driver_make_context (response.context_bytes, response.context_size) : -1;
  if (response.context_size && plan->context < 0)
    return false;
  if (response.partition)
    {
      switch (response.partition)
	{
	case KAD_PARTITION_ONE_V5:
	  plan->partition = LTO_PARTITION_ONE;
	  break;
	case KAD_PARTITION_BALANCED_V5:
	  plan->partition = LTO_PARTITION_BALANCED;
	  break;
	case KAD_PARTITION_NONE_V5:
	  plan->partition = LTO_PARTITION_NONE;
	  break;
	case KAD_PARTITION_1TO1_V5:
	  plan->partition = LTO_PARTITION_1TO1;
	  break;
	case KAD_PARTITION_MAX_V5:
	  plan->partition = LTO_PARTITION_MAX;
	  break;
	default:
	  gcc_unreachable ();
	}
    }
  return true;
}
