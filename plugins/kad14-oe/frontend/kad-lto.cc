/* SPDX-License-Identifier: GPL-3.0-or-later  */
#include "config.h"
#include "system.h"
#include "coretypes.h"
#include "backend.h"
#include "rtl.h"
#include "tree.h"
#include "flags.h"
#include "output.h"
#include "diagnostic-core.h"
#include "stringpool.h"
#include "attribs.h"
#include "kad-lto.h"
#include "kad-adapter.h"

namespace
{
const char origin_name[] = "*kad14 origin v1";
const unsigned field_count = 11;

bool
valid_text (const char *s)
{
  if (!s || !*s || strlen (s) > 256)
    return false;
  for (; *s; ++s)
    if ((unsigned char)*s < 33 || (unsigned char)*s > 126)
      return false;
  return true;
}

bool
valid_record (const kad_lto_origin &r)
{
  const bool generic = (r.actions & KAD_OE_GENERIC_NATIVE_V1) != 0;
  const unsigned capabilities
      = kad_oe_source_capabilities_v12 () | KAD_OE_GENERIC_NATIVE_V1;
  return valid_text (r.tcid) && valid_text (r.combination)
	 && valid_text (r.recipe) && (r.scenarios || generic)
	 && !(r.scenarios & ~3u) && !((r.prepare | r.generate | r.use) & ~63u)
	 && r.actions && !(r.actions & ~capabilities) && !(r.restrictions & ~7u)
	 && r.main_obligation == 1;
}
}

kad_lto_origin_state
kad_lto_read_origin (tree decl, kad_lto_origin *out)
{
  if (!decl || TREE_CODE (decl) != FUNCTION_DECL || !out)
    return KAD_LTO_INVALID;
  tree attr = lookup_attribute (origin_name, DECL_ATTRIBUTES (decl));
  if (!attr)
    return KAD_LTO_ORDINARY;
  if (lookup_attribute (origin_name, TREE_CHAIN (attr)))
    return KAD_LTO_INVALID;
  tree values[field_count];
  tree arg = TREE_VALUE (attr);
  for (unsigned i = 0; i < field_count; ++i)
    {
      if (!arg || TREE_CODE (arg) != TREE_LIST || TREE_PURPOSE (arg))
	return KAD_LTO_INVALID;
      values[i] = TREE_VALUE (arg);
      if (!values[i])
	return KAD_LTO_INVALID;
      arg = TREE_CHAIN (arg);
    }
  if (arg)
    return KAD_LTO_INVALID;
  unsigned numbers[8];
  for (unsigned i = 0; i < 8; ++i)
    {
      tree v = values[i < 1 ? i : i + 3];
      if (TREE_CODE (v) != INTEGER_CST || !tree_fits_uhwi_p (v)
	  || tree_to_uhwi (v) > 0xffffffffu)
	return KAD_LTO_INVALID;
      numbers[i] = tree_to_uhwi (v);
    }
  if (numbers[0] != 3 && numbers[0] != 4)
    return KAD_LTO_INVALID;
  const char *strings[3];
  for (unsigned i = 0; i < 3; ++i)
    {
      tree v = values[i + 1];
      if (TREE_CODE (v) != STRING_CST || TREE_STRING_LENGTH (v) < 2
	  || TREE_STRING_LENGTH (v) > 257)
	return KAD_LTO_INVALID;
      strings[i] = TREE_STRING_POINTER (v);
      if (strings[i][TREE_STRING_LENGTH (v) - 1] != 0
	  || strlen (strings[i]) + 1 != (size_t)TREE_STRING_LENGTH (v))
	return KAD_LTO_INVALID;
    }
  kad_lto_origin r
      = { strings[0], strings[1], strings[2], numbers[1], numbers[2],
	  numbers[3], numbers[4], numbers[5], numbers[6], numbers[7] };
  if (!valid_record (r) || numbers[0] != kad_lto_origin_version (r))
    return KAD_LTO_INVALID;
  *out = r;
  return KAD_LTO_VALID;
}

bool
kad_lto_write_origin (tree decl, const kad_lto_origin &r)
{
  if (!decl || TREE_CODE (decl) != FUNCTION_DECL || !valid_record (r)
      || lookup_attribute (origin_name, DECL_ATTRIBUTES (decl)))
    return false;
  tree args = NULL_TREE;
  unsigned fields[] = { r.scenarios, r.prepare,	     r.generate,       r.use,
			r.actions,   r.restrictions, r.main_obligation };
  for (unsigned i = ARRAY_SIZE (fields); i-- > 0;)
    args = tree_cons (NULL_TREE, build_int_cst (unsigned_type_node, fields[i]),
		      args);
  const char *strings[] = { r.tcid, r.combination, r.recipe };
  for (unsigned i = ARRAY_SIZE (strings); i-- > 0;)
    args = tree_cons (NULL_TREE,
		      build_string (strlen (strings[i]) + 1, strings[i]), args);
  args = tree_cons (
      NULL_TREE, build_int_cst (unsigned_type_node, kad_lto_origin_version (r)),
      args);
  DECL_ATTRIBUTES (decl)
      = tree_cons (get_identifier (origin_name), args, DECL_ATTRIBUTES (decl));
  return true;
}

namespace
{
kad_lto_origin tu_origin;
kad_lto_storage tu_storage;
bool have_tu_origin;
kad_lto_consumer consumer;

unsigned
checksum (const unsigned char *p, unsigned n)
{
  unsigned h = 2166136261u;
  for (unsigned i = 0; i < n; ++i)
    h = (h ^ p[i]) * 16777619u;
  return h;
}
void
put32 (unsigned char *p, unsigned v)
{
  for (unsigned i = 0; i < 4; ++i)
    p[i] = v >> (8 * i);
}
unsigned
get32 (const unsigned char *p)
{
  unsigned v = 0;
  for (unsigned i = 0; i < 4; ++i)
    v |= unsigned (p[i]) << (8 * i);
  return v;
}
}

void
kad_lto_set_consumer (kad_lto_consumer fn)
{
  consumer = fn;
}
const kad_lto_origin *
kad_lto_tu_origin ()
{
  return have_tu_origin ? &tu_origin : NULL;
}

bool
kad_lto_set_tu_origin (const kad_lto_origin &r)
{
  if (!valid_record (r))
    return false;
  if (have_tu_origin)
    {
      if (strcmp (r.tcid, tu_origin.tcid)
	  || strcmp (r.combination, tu_origin.combination)
	  || strcmp (r.recipe, tu_origin.recipe))
	return false;
      tu_origin.scenarios |= r.scenarios;
      tu_origin.prepare |= r.prepare;
      tu_origin.generate |= r.generate;
      tu_origin.use |= r.use;
      tu_origin.actions |= r.actions;
      tu_origin.restrictions |= r.restrictions;
      return true;
    }
  const char *v[] = { r.tcid, r.combination, r.recipe };
  for (unsigned i = 0; i < 3; ++i)
    strcpy (tu_storage.text[i], v[i]);
  tu_origin = r;
  tu_origin.tcid = tu_storage.text[0];
  tu_origin.combination = tu_storage.text[1];
  tu_origin.recipe = tu_storage.text[2];
  have_tu_origin = true;
  return true;
}

unsigned
kad_lto_encode_tu (unsigned char *p, unsigned capacity, const kad_lto_origin &r)
{
  if (!p || capacity < KAD_LTO_TU_MAX || !valid_record (r))
    return 0;
  put32 (p, kad_lto_origin_version (r));
  unsigned fields[] = { r.scenarios, r.prepare,	     r.generate,       r.use,
			r.actions,   r.restrictions, r.main_obligation };
  for (unsigned i = 0; i < 7; ++i)
    put32 (p + 4 + i * 4, fields[i]);
  unsigned n = 32;
  const char *v[] = { r.tcid, r.combination, r.recipe };
  for (unsigned i = 0; i < 3; ++i)
    {
      unsigned len = strlen (v[i]);
      put32 (p + n, len);
      n += 4;
      memcpy (p + n, v[i], len);
      n += len;
    }
  put32 (p + n, checksum (p, n));
  return n + 4;
}

bool
kad_lto_decode_tu (const unsigned char *p, unsigned n, kad_lto_origin *out,
		   kad_lto_storage *storage)
{
  if (!p || !out || !storage || n < 51 || n > KAD_LTO_TU_MAX
      || (get32 (p) != 3 && get32 (p) != 4)
      || get32 (p + n - 4) != checksum (p, n - 4))
    return false;
  unsigned fields[7];
  for (unsigned i = 0; i < 7; ++i)
    fields[i] = get32 (p + 4 + i * 4);
  unsigned at = 32;
  for (unsigned i = 0; i < 3; ++i)
    {
      if (n - 4 - at < 4)
	return false;
      unsigned len = get32 (p + at);
      at += 4;
      if (!len || len > 256 || len > n - 4 - at)
	return false;
      memcpy (storage->text[i], p + at, len);
      storage->text[i][len] = 0;
      if (strlen (storage->text[i]) != len)
	return false;
      at += len;
    }
  if (at != n - 4)
    return false;
  kad_lto_origin r
      = { storage->text[0], storage->text[1], storage->text[2], fields[0],
	  fields[1],	    fields[2],	      fields[3],	fields[4],
	  fields[5],	    fields[6] };
  if (!valid_record (r) || get32 (p) != kad_lto_origin_version (r))
    return false;
  *out = r;
  return true;
}

bool
kad_lto_consume_tu (const unsigned char *p, unsigned n, const char *file)
{
  kad_lto_origin r;
  kad_lto_storage storage;
  return kad_lto_decode_tu (p, n, &r, &storage) && consumer
	 && consumer (r, file) && kad_lto_set_tu_origin (r);
}

/* Record the native link dependency after IR serialization. Keep the
   reference through section GC. Validated LTO output omits it. */
void
kad_lto_finish_native_reference (FILE *file)
{
  if (!flag_generate_lto || in_lto_p || !kad_frontend_selected ())
    return;
#if SUPPORTS_SHF_GNU_RETAIN
  const char *symbol = "__kad_v1_consumer_required";
  section *previous = in_section;
  switch_to_section (get_section (".kad.consumer.required",
				  SECTION_WRITE | SECTION_RETAIN, NULL_TREE));
  assemble_align (POINTER_SIZE);
  fputs ("\t.hidden ", file);
  assemble_name_raw (file, symbol);
  fputc ('\n', file);
  assemble_integer (gen_rtx_SYMBOL_REF (Pmode, symbol),
		    POINTER_SIZE / BITS_PER_UNIT, POINTER_SIZE, 1);
  if (previous)
    switch_to_section (previous);
#else
  error_at (UNKNOWN_LOCATION,
	    "controlled LTO requires retained-section assembler support");
#endif
}
