/* Minimal per-function provenance carried by native GCC LTO trees.
   SPDX-License-Identifier: GPL-3.0-or-later  */
#ifndef GCC_KAD_LTO_H
#define GCC_KAD_LTO_H
#include "kad-product-abi.h"

/* Validate input compatibility and the current platform before using a
   function origin. Ordinary functions have no record. Check translation-unit
   entry requirements independently. */
struct kad_lto_origin
{
  const char *tcid;
  const char *combination;
  const char *recipe;
  unsigned scenarios; /* Legacy coarse classes; zero for generic.  */
  unsigned prepare, generate, use; /* PGO/CFGO/CS/AFDO/BOLT/branch-use bits.  */
  unsigned actions;	 /* Stable execution classes. */
  unsigned restrictions; /* Explicit negative constraints. */
  unsigned main_obligation;
};

/* Record versions 3 and 4 require the native consumer reference. Version 4
   carries generic actions with values in GCC's option stream. Rebuild input
   in versions 1 and 2. */
static inline unsigned
kad_lto_origin_version (const kad_lto_origin &r)
{
  return (r.actions & KAD_OE_GENERIC_NATIVE_V1) ? 4u : 3u;
}
enum kad_lto_origin_state
{
  KAD_LTO_ORDINARY,
  KAD_LTO_VALID,
  KAD_LTO_INVALID
};
/* Strings returned by read are borrowed GCC tree storage, used immediately.
   No opaque GCC tree or pointer is passed through the Core ABI.  */
extern kad_lto_origin_state kad_lto_read_origin (tree, kad_lto_origin *);
extern bool kad_lto_write_origin (tree, const kad_lto_origin &);
/* Translation-unit record in the native uncompressed LTO metadata section. */
const unsigned KAD_LTO_TU_MARKER = 0x4b;
const unsigned KAD_LTO_TU_MAX = 816;
/* Checked streams encode the native minor as a negative value so a native
   reader can report an incompatible format. Ordinary minors are nonnegative. */
static inline int
kad_lto_controlled_minor (int native_minor)
{
  gcc_assert (native_minor >= 0 && native_minor <= INT16_MAX);
  return -native_minor - 1;
}
struct kad_lto_storage
{
  char text[3][257];
};
typedef bool (*kad_lto_consumer) (const kad_lto_origin &, const char *);
extern void kad_lto_set_consumer (kad_lto_consumer);
extern bool kad_lto_set_tu_origin (const kad_lto_origin &);
extern const kad_lto_origin *kad_lto_tu_origin ();
extern unsigned kad_lto_encode_tu (unsigned char *, unsigned,
				   const kad_lto_origin &);
extern bool kad_lto_decode_tu (const unsigned char *, unsigned,
			       kad_lto_origin *, kad_lto_storage *);
extern bool kad_lto_consume_tu (const unsigned char *, unsigned, const char *);
/* Emit the native consumer reference once, after producer IR serialization. */
extern void kad_lto_finish_native_reference (FILE *);
#endif
