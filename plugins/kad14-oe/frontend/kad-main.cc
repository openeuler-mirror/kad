/* SPDX-License-Identifier: GPL-3.0-or-later
   GCC entry passes for the native frontend. */
#include "config.h"
#include "system.h"
#include "coretypes.h"
#include "backend.h"
#include "tree.h"
#include "gimple.h"
#include "tree-pass.h"
#include "ssa.h"
#include "cgraph.h"
#include "diagnostic-core.h"
#include "attribs.h"
#include "gimple-iterator.h"
#include "tree-into-ssa.h"
#include "stringpool.h"
#include "output.h"
#include "kad-adapter.h"
#include "kad-main.h"
#include "flags.h"
#include "kad-lto.h"

namespace
{
/* Cache declaration UIDs only within this process. After LTO input validation,
   use the serialized declaration identity. */
const char main_identity[] = "*kad14 main v1";
const char guard_identity[] = "*kad14 guard v1";
unsigned protected_main_uid;
unsigned owned_guard_uid;
bool assembly_registered;

bool
program_main_p (tree decl)
{
  if (!decl || TREE_CODE (decl) != FUNCTION_DECL || !TREE_PUBLIC (decl))
    return false;
  const char *name = IDENTIFIER_POINTER (DECL_ASSEMBLER_NAME (decl));
  if (*name == '*')
    ++name;
  return !strcmp (name, "main");
}

bool
digest_p (const char *s)
{
  if (!s || strlen (s) != 64)
    return false;
  for (unsigned i = 0; i != 64; ++i)
    if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
      return false;
  return true;
}

bool
resource_valid_p (const KadGuardTextV1 *r)
{
  return r && r->size == sizeof (*r) && r->abi_version == 1 && r->guard_abi == 1
	 && !r->development_test && r->text && r->text_length
	 && r->text_length < 4 * 1024 * 1024
	 && strlen (r->text) == r->text_length && r->entry_symbol
	 && r->startup_symbol && digest_p (r->contract_digest)
	 && digest_p (r->policy_digest)
	 && strstr (r->entry_symbol, r->contract_digest)
	 && strstr (r->entry_symbol, r->policy_digest);
}

/* Both declarations carry the same bounded resource identity.  Native GCC
   streams DECL_ATTRIBUTES through WPA and LTRANS; no producer UID crosses
   processes.  Unknown, duplicate or malformed records fail closed.  */
bool
identity_matches (tree decl, const char *name, const KadGuardTextV1 *r)
{
  if (!resource_valid_p (r))
    return false;
  tree attr = lookup_attribute (name, DECL_ATTRIBUTES (decl));
  if (!attr || lookup_attribute (name, TREE_CHAIN (attr)))
    return false;
  const char *values[]
      = { r->entry_symbol, r->contract_digest, r->policy_digest };
  tree arg = TREE_VALUE (attr);
  for (unsigned i = 0; i != ARRAY_SIZE (values); ++i)
    {
      if (!arg || TREE_CODE (arg) != TREE_LIST || TREE_PURPOSE (arg))
	return false;
      tree value = TREE_VALUE (arg);
      size_t length = strlen (values[i]) + 1;
      if (!value || TREE_CODE (value) != STRING_CST
	  || (size_t)TREE_STRING_LENGTH (value) != length
	  || memcmp (TREE_STRING_POINTER (value), values[i], length))
	return false;
      arg = TREE_CHAIN (arg);
    }
  return !arg;
}

void
write_identity (tree decl, const char *name, const KadGuardTextV1 *r)
{
  const char *values[]
      = { r->entry_symbol, r->contract_digest, r->policy_digest };
  tree args = NULL_TREE;
  for (unsigned i = ARRAY_SIZE (values); i-- > 0;)
    args = tree_cons (NULL_TREE,
		      build_string (strlen (values[i]) + 1, values[i]), args);
  DECL_ATTRIBUTES (decl)
      = tree_cons (get_identifier (name), args, DECL_ATTRIBUTES (decl));
}

/* Match the complete resource identity. Validate the entire optional table,
   including when the primary matches. A legacy 64-byte view supplies only its
   primary resource. */
const KadGuardTextV1 *
select_main_guard (const KadGuardTextV1 *primary, tree decl)
{
  if (!resource_valid_p (primary))
    return NULL;
  if (!in_lto_p)
    return primary;
  if (!kad_frontend_lto_validated () || !program_main_p (decl))
    return NULL;
  const KadGuardTextV1 *match
      = identity_matches (decl, main_identity, primary) ? primary : NULL;
  const KadGuardTextCompatV1 *extension = kad_frontend_guard_compat (primary);
  if (!extension)
    return match;
  if (&extension->base != primary
      || extension->base.size != sizeof (KadGuardTextV1))
    return NULL;
  if (extension->compat_abi != 1 || !extension->compatible_count
      || extension->compatible_count > 4 || !extension->compatible_resources)
    return NULL;
  for (unsigned i = 0; i < extension->compatible_count; ++i)
    {
      const KadGuardTextV1 *candidate = &extension->compatible_resources[i];
      if (candidate->size != sizeof (KadGuardTextV1)
	  || !resource_valid_p (candidate)
	  || candidate->guard_abi != primary->guard_abi
	  || strcmp (candidate->policy_digest, primary->policy_digest)
	  || !strcmp (candidate->entry_symbol, primary->entry_symbol)
	  || !strcmp (candidate->contract_digest, primary->contract_digest))
	return NULL;
      for (unsigned j = 0; j < i; ++j)
	{
	  const KadGuardTextV1 *previous = &extension->compatible_resources[j];
	  if (!strcmp (candidate->entry_symbol, previous->entry_symbol)
	      || !strcmp (candidate->contract_digest,
			  previous->contract_digest))
	    return NULL;
	}
      if (identity_matches (decl, main_identity, candidate))
	{
	  if (match)
	    return NULL;
	  match = candidate;
	}
    }
  return match;
}

/* Recover only a producer's previously protected main, including when new
   automatic selections are disabled. */
bool
restore_main_identity (const KadGuardTextV1 *r)
{
  if (!kad_frontend_lto_validated () || !program_main_p (cfun->decl)
      || !identity_matches (cfun->decl, main_identity, r))
    return false;
  tree guard = NULL_TREE;
  basic_block bb;
  FOR_EACH_BB_FN (bb, cfun)
  for (gimple_stmt_iterator it = gsi_start_bb (bb); !gsi_end_p (it);
       gsi_next (&it))
    {
      gimple *stmt = gsi_stmt (it);
      if (!is_gimple_call (stmt))
	continue;
      tree decl = gimple_call_fndecl (stmt);
      if (!decl || !lookup_attribute (guard_identity, DECL_ATTRIBUTES (decl)))
	continue;
      /* Reject even two calls to the exact owned declaration.  */
      if (guard || !identity_matches (decl, guard_identity, r)
	  || !DECL_EXTERNAL (decl) || !TREE_PUBLIC (decl)
	  || !DECL_ARTIFICIAL (decl) || TREE_READONLY (decl)
	  || DECL_PURE_P (decl)
	  || TYPE_ARG_TYPES (TREE_TYPE (decl)) != void_list_node
	  || TREE_TYPE (TREE_TYPE (decl)) != void_type_node
	  || gimple_call_num_args (stmt)
	  || strcmp (IDENTIFIER_POINTER (DECL_ASSEMBLER_NAME (decl)),
		     r->entry_symbol))
	return false;
      guard = decl;
    }
  if (!guard)
    return false;
  owned_guard_uid = DECL_UID (guard);
  protected_main_uid = DECL_UID (cfun->decl);
  return true;
}

bool
can_protect_p (const KadGuardTextV1 *r)
{
  if (!cfun || !cfun->cfg || !r || !cgraph_node::get (cfun->decl))
    return false;
  const char *const attributes[] = { "naked", "interrupt", "ifunc" };
  for (unsigned i = 0; i != ARRAY_SIZE (attributes); ++i)
    if (lookup_attribute (attributes[i], DECL_ATTRIBUTES (cfun->decl)))
      return false;
  /* Check the whole symbol table, including variables and user declarations,
     rather than granting ownership to an existing function of the same name.
     */
  symtab_node *entry
      = symtab_node::get_for_asmname (get_identifier (r->entry_symbol));
  if (entry
      && (TREE_CODE (entry->decl) != FUNCTION_DECL
	  || !DECL_EXTERNAL (entry->decl)
	  || DECL_UID (entry->decl) != owned_guard_uid))
    return false;
  if (symtab_node::get_for_asmname (get_identifier (r->startup_symbol)))
    return false;
  basic_block first = ENTRY_BLOCK_PTR_FOR_FN (cfun);
  return EDGE_COUNT (first->succs) == 1
	 && single_succ (first) != EXIT_BLOCK_PTR_FOR_FN (cfun);
}

bool
insert_guard (const KadGuardTextV1 *r)
{
  if (!can_protect_p (r) || protected_main_uid
      || lookup_attribute (main_identity, DECL_ATTRIBUTES (cfun->decl)))
    return false;
  tree decl = build_fn_decl (
      r->entry_symbol, build_function_type_list (void_type_node, NULL_TREE));
  TREE_PUBLIC (decl) = 1;
  DECL_EXTERNAL (decl) = 1;
  DECL_ARTIFICIAL (decl) = 1;
  TREE_NOTHROW (decl) = 1;
  TREE_USED (decl) = 1;
  /* Deliberately neither pure nor const: the real call is a memory barrier
     with observable side effects, even if the selected algorithm NO_MATCHes.
     */
  cgraph_node *target = cgraph_node::get_create (decl);
  owned_guard_uid = DECL_UID (decl);
  write_identity (decl, guard_identity, r);
  write_identity (cfun->decl, main_identity, r);
  /* The native early local pure/const pass already ran.  A formerly empty
     main now has an opaque side effect; do not retain its inferred purity.  */
  cgraph_node::get (cfun->decl)->set_const_flag (false, false);
  cgraph_node::get (cfun->decl)->set_pure_flag (false, false);
  basic_block first = single_succ (ENTRY_BLOCK_PTR_FOR_FN (cfun));
  gcall *call = gimple_build_call (decl, 0);
  gimple_set_location (call, DECL_SOURCE_LOCATION (cfun->decl));
  if (DECL_INITIAL (cfun->decl)
      && TREE_CODE (DECL_INITIAL (cfun->decl)) == BLOCK)
    gimple_set_block (call, DECL_INITIAL (cfun->decl));
  gimple_stmt_iterator start = gsi_after_labels (first);
  gsi_insert_before (&start, call, GSI_SAME_STMT);
  cgraph_node::get (cfun->decl)->create_edge (target, call, first->count);
  mark_virtual_operands_for_renaming (cfun);
  update_ssa (TODO_update_ssa);
  protected_main_uid = DECL_UID (cfun->decl);
  return true;
}

bool
reanchor_guard (const KadGuardTextV1 *r)
{
  if (!can_protect_p (r))
    return false;
  gcall *owned = NULL;
  basic_block bb;
  FOR_EACH_BB_FN (bb, cfun)
  for (gimple_stmt_iterator it = gsi_start_bb (bb); !gsi_end_p (it);
       gsi_next (&it))
    {
      gimple *s = gsi_stmt (it);
      if (!is_gimple_call (s))
	continue;
      tree decl = gimple_call_fndecl (s);
      if (!decl || DECL_UID (decl) != owned_guard_uid)
	continue;
      if (owned || gimple_call_num_args (s)
	  || strcmp (IDENTIFIER_POINTER (DECL_ASSEMBLER_NAME (decl)),
		     r->entry_symbol))
	return false;
      owned = as_a<gcall *> (s);
    }
  if (!owned)
    return false;
  basic_block first = single_succ (ENTRY_BLOCK_PTR_FOR_FN (cfun));
  cgraph_node *caller = cgraph_node::get (cfun->decl);
  cgraph_node *target = cgraph_node::get_create (gimple_call_fndecl (owned));
  cgraph_edge *edge = caller->get_edge (owned);
  if (edge && edge->callee != target)
    return false;
  if (!edge)
    edge = caller->create_edge (target, owned, first->count);
  gimple_stmt_iterator start = gsi_after_labels (first);
  if (gsi_end_p (start) || gsi_stmt (start) != owned)
    {
      gimple_stmt_iterator from = gsi_for_stmt (owned);
      gsi_move_before (&from, &start);
      mark_virtual_operands_for_renaming (cfun);
      update_ssa (TODO_update_ssa);
    }
  edge->count = first->count;
  return true;
}

const pass_data main_data
    = { SIMPLE_IPA_PASS, "kad_main", OPTGROUP_NONE, TV_NONE, 0, 0, 0, 0, 0 };

class pass_kad_main : public simple_ipa_opt_pass
{
public:
  pass_kad_main (gcc::context *ctxt) : simple_ipa_opt_pass (main_data, ctxt)
  {
  }
  bool
  gate (function *) final override
  {
    return !in_lto_p && kad_frontend_selected ();
  }
  unsigned
  execute (function *) final override
  {
    kad_frontend_record_origins ();
    unsigned visible_main_inserted = 0;
    const KadGuardTextV1 *r = kad_frontend_guard ();
    cgraph_node *node;
    FOR_EACH_DEFINED_FUNCTION (node)
    {
      if (!program_main_p (node->decl))
	continue;
      if (!resource_valid_p (r) || !node->has_gimple_body_p ())
	{
	  error_at (DECL_SOURCE_LOCATION (node->decl),
		    "KAD cannot protect selected program main");
	  continue;
	}
      push_cfun (DECL_STRUCT_FUNCTION (node->decl));
      bool ok = insert_guard (r);
      if (ok)
	visible_main_inserted = DECL_WEAK (node->decl) ? 2 : 1;
      pop_cfun ();
      if (!ok)
	error_at (DECL_SOURCE_LOCATION (node->decl),
		  "KAD cannot safely insert selected main protection");
    }
    kad_frontend_record_bolt_origin (visible_main_inserted);
    return 0;
  }
};

/* Check the function origin independently of both declaration roles. */
bool
streamed_main_obligation_p (function *fn)
{
  if (lookup_attribute (main_identity, DECL_ATTRIBUTES (fn->decl)))
    return true;
  if (!program_main_p (fn->decl))
    return false;
  kad_lto_origin origin;
  kad_lto_origin_state state = kad_lto_read_origin (fn->decl, &origin);
  if (state == KAD_LTO_INVALID
      || (state == KAD_LTO_VALID && origin.main_obligation))
    return true;
  basic_block bb;
  FOR_EACH_BB_FN (bb, fn)
  for (gimple_stmt_iterator it = gsi_start_bb (bb); !gsi_end_p (it);
       gsi_next (&it))
    {
      gimple *stmt = gsi_stmt (it);
      tree decl = is_gimple_call (stmt) ? gimple_call_fndecl (stmt) : NULL_TREE;
      if (decl && lookup_attribute (guard_identity, DECL_ATTRIBUTES (decl)))
	return true;
    }
  return false;
}

/* Emit resource assembly after transforming IPA passes and before
   output_in_order collects asm nodes. A slim producer streams the call and
   records. The partition owning main emits the assembly at native output. */
const pass_data asm_data = { SIMPLE_IPA_PASS,
			     "kad_main_asm",
			     OPTGROUP_NONE,
			     TV_NONE,
			     PROP_cfg | PROP_ssa,
			     0,
			     0,
			     0,
			     0 };

class pass_kad_main_asm : public simple_ipa_opt_pass
{
public:
  pass_kad_main_asm (gcc::context *ctxt) : simple_ipa_opt_pass (asm_data, ctxt)
  {
  }
  bool
  gate (function *) final override
  {
    return protected_main_uid || (in_lto_p && kad_frontend_lto_validated ());
  }
  unsigned
  execute (function *) final override
  {
    cgraph_node *node;
    FOR_EACH_DEFINED_FUNCTION (node)
    {
      if (!program_main_p (node->decl) || !node->has_gimple_body_p ()
	  || node->inlined_to || node->clone_of || node->in_other_partition)
	continue;
      node->get_body ();
      function *fn = DECL_STRUCT_FUNCTION (node->decl);
      if (!fn || !fn->cfg)
	{
	  error_at (DECL_SOURCE_LOCATION (node->decl),
		    "KAD cannot inspect selected main protection");
	  continue;
	}
      if (in_lto_p && !streamed_main_obligation_p (fn))
	{
	  error_at (
	      DECL_SOURCE_LOCATION (node->decl),
	      "controlled LTO input requires a protected main; "
	      "recompile the main source");
	  continue;
	}
      if (!in_lto_p && DECL_UID (node->decl) != protected_main_uid)
	continue;
      push_cfun (fn);
      const KadGuardTextV1 *r
	  = select_main_guard (kad_frontend_guard (), node->decl);
      if (assembly_registered || (in_lto_p && !restore_main_identity (r))
	  || !resource_valid_p (r) || !reanchor_guard (r))
	error_at (DECL_SOURCE_LOCATION (node->decl),
		  "KAD selected main protection did not survive IPA");
      else
	{
	  symtab->finalize_toplevel_asm (
	      build_string (int (r->text_length + 1), r->text));
	  assembly_registered = true;
	}
      pop_cfun ();
    }
    return 0;
  }
};

const pass_data reanchor_data = { GIMPLE_PASS,
				  "kad_main_reanchor",
				  OPTGROUP_NONE,
				  TV_NONE,
				  PROP_cfg | PROP_ssa,
				  0,
				  0,
				  0,
				  0 };

class pass_kad_main_reanchor : public gimple_opt_pass
{
public:
  pass_kad_main_reanchor (gcc::context *ctxt)
      : gimple_opt_pass (reanchor_data, ctxt)
  {
  }
  bool
  gate (function *fn) final override
  {
    return (protected_main_uid && DECL_UID (fn->decl) == protected_main_uid)
	   || (in_lto_p && kad_frontend_lto_validated ()
	       && streamed_main_obligation_p (fn));
  }
  unsigned
  execute (function *) final override
  {
    const KadGuardTextV1 *r
	= select_main_guard (kad_frontend_guard (), cfun->decl);
    if (!assembly_registered || (in_lto_p && !restore_main_identity (r))
	|| !resource_valid_p (r) || !reanchor_guard (r))
      error_at (DECL_SOURCE_LOCATION (cfun->decl),
		"KAD selected main protection did not survive optimization");
    return 0;
  }
};
}

bool
kad_main_known_role_p (tree decl)
{
  return decl && TREE_CODE (decl) == FUNCTION_DECL
	 && (lookup_attribute (main_identity, DECL_ATTRIBUTES (decl))
	     || lookup_attribute (guard_identity, DECL_ATTRIBUTES (decl)));
}

bool
kad_main_origin_required_p (tree decl)
{
  return decl && TREE_CODE (decl) == FUNCTION_DECL
	 && lookup_attribute (main_identity, DECL_ATTRIBUTES (decl));
}

bool
kad_main_has_protected_definition ()
{
  cgraph_node *node;
  unsigned found = 0;
  FOR_EACH_DEFINED_FUNCTION (node)
  {
    if (!program_main_p (node->decl) || node->inlined_to || node->clone_of
	|| node->in_other_partition || !node->has_gimple_body_p ())
      continue;
    kad_lto_origin origin;
    if (kad_main_origin_required_p (node->decl)
	&& kad_lto_read_origin (node->decl, &origin) == KAD_LTO_VALID
	&& origin.main_obligation)
      ++found;
  }
  return found == 1;
}

simple_ipa_opt_pass *
make_pass_kad_main (gcc::context *ctxt)
{
  return new pass_kad_main (ctxt);
}

simple_ipa_opt_pass *
make_pass_kad_main_asm (gcc::context *ctxt)
{
  return new pass_kad_main_asm (ctxt);
}

gimple_opt_pass *
make_pass_kad_main_reanchor (gcc::context *ctxt)
{
  return new pass_kad_main_reanchor (ctxt);
}
