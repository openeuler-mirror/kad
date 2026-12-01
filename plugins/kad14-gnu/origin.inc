/* SPDX-License-Identifier: GPL-3.0-or-later
 * Selective native tree attribute codec; no TU envelope or object scanner. */
typedef KadOeLtoOriginV4 kad_lto_origin;
enum kad_lto_origin_state { KAD_LTO_ORDINARY, KAD_LTO_VALID, KAD_LTO_INVALID };
const unsigned KAD_LTO_PROTOTYPE_R01 = 1;
const char output_role[]="*kad GNU WPA output v1";
static bool output_witness(tree decl,const kad_lto_origin &origin,int actual_kind) {
 tree attr=lookup_attribute(output_role,DECL_ATTRIBUTES(decl));
 if(!attr || lookup_attribute(output_role,TREE_CHAIN(attr)))return false;
 tree arg=TREE_VALUE(attr),v[4];
 for(unsigned i=0;i<4;++i) {
  if(!arg || TREE_CODE(arg)!=TREE_LIST || TREE_PURPOSE(arg))return false;
  v[i]=TREE_VALUE(arg); if(!v[i])return false;arg=TREE_CHAIN(arg);
 }
 if(arg || TREE_CODE(v[0])!=INTEGER_CST || !tree_fits_uhwi_p(v[0]) || tree_to_uhwi(v[0])!=1
    || TREE_CODE(v[1])!=INTEGER_CST || !tree_fits_uhwi_p(v[1]))return false;
 auto kind=tree_to_uhwi(v[1]);
 if(kind!=LTO_LINKER_OUTPUT_EXEC && kind!=LTO_LINKER_OUTPUT_PIE)return false;
 if(actual_kind!=LTO_LINKER_OUTPUT_UNKNOWN && kind!=unsigned(actual_kind))return false;
 const char *expected[]={origin.tcid,origin.combination};
 for(unsigned i=0;i<2;++i) {
  tree value=v[i+2];size_t length=strlen(expected[i])+1;
  if(TREE_CODE(value)!=STRING_CST || size_t(TREE_STRING_LENGTH(value))!=length
     || memcmp(TREE_STRING_POINTER(value),expected[i],length))return false;
 }
 return true;
}
static bool write_output_witness(tree decl,const kad_lto_origin &origin) {
 if(lookup_attribute(output_role,DECL_ATTRIBUTES(decl)))return false;
 tree args=tree_cons(NULL_TREE,build_string(strlen(origin.combination)+1,origin.combination),NULL_TREE);
 args=tree_cons(NULL_TREE,build_string(strlen(origin.tcid)+1,origin.tcid),args);
 args=tree_cons(NULL_TREE,build_int_cst(unsigned_type_node,flag_lto_linker_output),args);
 args=tree_cons(NULL_TREE,build_int_cst(unsigned_type_node,1),args);
 DECL_ATTRIBUTES(decl)=tree_cons(get_identifier(output_role),args,DECL_ATTRIBUTES(decl));
 return true;
}
namespace {
const char origin_name[] = "*kad14 origin v1";
const unsigned field_count = 11;

bool valid_text (const char *s)
{
  if (!s || !*s || strlen (s) > 256)
    return false;
  for (; *s; ++s)
    if ((unsigned char) *s < 33 || (unsigned char) *s > 126)
      return false;
  return true;
}

bool valid_record (const kad_lto_origin &r)
{
  return valid_text (r.tcid) && valid_text (r.combination)
    && valid_text (r.recipe) && r.scenarios && !(r.scenarios & ~3u)
    && !((r.prepare | r.generate | r.use) & ~63u)
    && r.actions && !(r.actions & ~(KAD_LTO_PROTOTYPE_R01
				 ))
    && !(r.restrictions & ~7u) && r.main_obligation == 1;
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
  if (numbers[0] != 2)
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
	  || strlen (strings[i]) + 1 != (size_t) TREE_STRING_LENGTH (v))
	return KAD_LTO_INVALID;
    }
  kad_lto_origin r = { strings[0], strings[1], strings[2],
    numbers[1], numbers[2], numbers[3], numbers[4], numbers[5],
    numbers[6], numbers[7] };
  if (!valid_record (r))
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
  unsigned fields[] = { r.scenarios, r.prepare, r.generate, r.use,
    r.actions, r.restrictions, r.main_obligation };
  for (unsigned i = ARRAY_SIZE (fields); i-- > 0;)
    args = tree_cons (NULL_TREE, build_int_cst (unsigned_type_node, fields[i]), args);
  const char *strings[] = { r.tcid, r.combination, r.recipe };
  for (unsigned i = ARRAY_SIZE (strings); i-- > 0;)
    args = tree_cons (NULL_TREE, build_string (strlen (strings[i]) + 1, strings[i]), args);
  args = tree_cons (NULL_TREE, build_int_cst (unsigned_type_node, 2), args);
  DECL_ATTRIBUTES (decl) = tree_cons (get_identifier (origin_name), args,
				     DECL_ATTRIBUTES (decl));
  return true;
}
