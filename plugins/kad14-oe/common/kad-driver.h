/* SPDX-License-Identifier: GPL-3.0-or-later  */
#ifndef GCC_KAD_DRIVER_H
#define GCC_KAD_DRIVER_H
#include "kad-product-abi.h"
/* Inherit the immutable invocation context as a read-only file. Use pread
   so child processes do not change the shared descriptor position. */
extern bool kad_driver_decide_v12 (const KadOeDriverRequestV12 &,
				   KadOeDriverResponseV12 *,
				   const KadOeScalarV1 * = NULL, unsigned = 0);
extern bool kad_driver_valid_context_fd (int);
extern bool kad_driver_check_context (int);
extern int kad_driver_make_context (const void *, unsigned);
extern void kad_driver_release_context ();
struct Kad14CompilerAttachV1;
extern const Kad14CompilerAttachV1 *kad_driver_compiler_abi ();
extern bool kad_driver_frontend_compatible (const char *);
extern void kad_driver_set_inheritance (bool);

/* Check the component response against the driver's request and ABI limits. */
static inline bool
kad_driver_response_valid_p (const KadOeDriverRequestV12 &request,
			     const KadOeDriverResponseV12 &response)
{
  const KadOeDriverRequestV8 &native = request.original;
  const KadOeDriverRequestV5 &r = native.original;
  const char *lto = response.lto_argument;
  if (response.size != sizeof response || response.abi_version != 12
      || response.reserved || response.offer_native_link > 1
      || !memchr (lto, 0, sizeof response.lto_argument)
      || response.partition == KAD_PARTITION_OTHER_V5
      || response.partition > KAD_PARTITION_MAX_V5
      || response.context_size > 4096
      || (response.context_size && !response.context_bytes))
    return false;
  if (*lto && strcmp (lto, "auto") && strcmp (lto, "jobserver"))
    {
      unsigned jobs = 0;
      for (const char *p = lto; *p; ++p)
	{
	  if (*p < '0' || *p > '9' || jobs > (INT_MAX - (*p - '0')) / 10u)
	    return false;
	  jobs = jobs * 10u + (*p - '0');
	}
      if (!jobs || *lto == '0')
	return false;
    }
  if ((*lto || response.partition || response.offer_native_link)
      && (!response.context_size || r.automatic_off))
    return false;
  if (*lto || response.partition)
    {
      if (r.output_kind > KAD_OUTPUT_OBJECT_V5 || native.phase > KAD_LINK_V8
	  || (r.output_kind == KAD_OUTPUT_OBJECT_V5
	      && native.phase != KAD_COMPILE_V8)
	  || (r.output_kind == KAD_OUTPUT_EXEC_V5
	      && native.phase == KAD_COMPILE_V8)
	  || r.no_use_linker_plugin || !r.plugin_supported
	  || (*lto && r.lto_intent != -1)
	  || (response.partition
	      && (r.partition != KAD_PARTITION_DEFAULT_V5
		  || (!*lto && r.lto_intent != 1))))
	return false;
    }
  if (response.offer_native_link)
    {
      if (native.phase == KAD_COMPILE_V8 || native.phase > KAD_LINK_V8
	  || r.output_kind != KAD_OUTPUT_EXEC_V5 || !native.native_constraints
	  || native.native_bolt_custom || r.no_use_linker_plugin
	  || r.lto_intent == 1 || *lto || response.partition)
	return false;
      for (unsigned i = 0; i < KAD_OPTIONS_V8; ++i)
	{
	  const KadOeNativeOptionV8 &option = native.options[i];
	  const int required = i < KAD_JUMPS_V8;
	  if (!option.allows || option.origin > KAD_OE_AUTO_V3
	      || (i == KAD_BOLT_V8
		      ? option.value || option.origin != KAD_OE_DEFAULT_V3
		      : option.origin != KAD_OE_DEFAULT_V3
			    && option.value != required))
	    return false;
	}
    }
  return true;
}
#endif
