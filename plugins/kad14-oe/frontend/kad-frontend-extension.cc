/* GCC-matched frontend extension.  Keep the exact native pass sequence,
   including the reanchor immediately before expansion.
   SPDX-License-Identifier: GPL-3.0-or-later  */
#include "config.h"
#include "system.h"
#include "coretypes.h"
#include "backend.h"
#include "tree.h"
#include "tree-pass.h"
#include "context.h"
#include "opts.h"
#include "flags.h"
#include "diagnostic-core.h"
#include "kad-adapter.h"
#include "kad-lto.h"
#include "kad-main.h"
#include <oe-compiler-extension.h>
#include "oe-extension-layout.h"

extern "C" { int plugin_is_GPL_compatible; }
extern simple_ipa_opt_pass *make_pass_kad_main (gcc::context *);
extern simple_ipa_opt_pass *make_pass_kad_main_asm (gcc::context *);
extern gimple_opt_pass *make_pass_kad_main_reanchor (gcc::context *);
extern int kad_enter_pass (const opt_pass *);

static const oe_option_executor *native_executor;
bool
kad_write_default (unsigned id, int value, const char *text)
{
  if (!native_executor->set_default (id, value, text))
    fatal_error (input_location, "failed to apply native option %qs",
                 id < cl_options_count ? cl_options[id].opt_text : "<unknown>");
  return true;
}
bool
kad_write_partition (int partition)
{
  if (!native_executor->set_lto_partition (partition))
    fatal_error (input_location, "failed to apply native LTO partition");
  return true;
}

namespace
{
struct input_origin
{
  kad_lto_origin record;
  kad_lto_storage storage;
};

unsigned
write_tu (unsigned char *bytes, unsigned size)
{
  const kad_lto_origin *origin = kad_lto_tu_origin ();
  if (!origin)
    return 0;
  unsigned count = kad_lto_encode_tu (bytes, size, *origin);
  return count ? count : size + 1;
}

void *
read_tu (const unsigned char *bytes, unsigned size, const char *file)
{
  input_origin *input = new input_origin;
  if (kad_lto_decode_tu (bytes, size, &input->record, &input->storage)
      && kad_lto_consume_tu (bytes, size, file))
    return input;
  delete input;
  return NULL;
}

static void
kad_validate_decl_origin (tree decl, const kad_lto_origin *tu, const char *file)
{
  if (!decl || TREE_CODE (decl) != FUNCTION_DECL)
    return;
  kad_lto_origin r;
  kad_lto_origin_state status = kad_lto_read_origin (decl, &r);
  if ((!tu && kad_main_known_role_p (decl))
      || (status != KAD_LTO_VALID && kad_main_origin_required_p (decl))
      || status == KAD_LTO_INVALID
      || (status == KAD_LTO_VALID
	  && (!tu || strcmp (r.tcid, tu->tcid)
	      || strcmp (r.combination, tu->combination)
	      || strcmp (r.recipe, tu->recipe) || (r.scenarios & ~tu->scenarios)
	      || (r.prepare & ~tu->prepare) || (r.generate & ~tu->generate)
	      || (r.use & ~tu->use) || (r.actions & ~tu->actions)
	      || (r.restrictions & ~tu->restrictions))))
    fatal_error (
	input_location,
	"missing or inconsistent controlled LTO record in %qs; "
	"recompile from source",
	file);
}


void
check_decl (tree decl, const void *opaque, const char *file)
{
  const input_origin *input = static_cast<const input_origin *> (opaque);
  kad_validate_decl_origin (decl, input ? &input->record : NULL, file);
}

void
finish_tu (void *opaque)
{
  if (opaque)
    delete static_cast<input_origin *> (opaque);
  else
    kad_frontend_note_ordinary_lto ();
}

void
initialize ()
{
  struct register_pass_info passes[] = {
    { make_pass_kad_main (g), "emutls", 1, PASS_POS_INSERT_AFTER },
    { make_pass_kad_main_asm (g), "simdclone", 1, PASS_POS_INSERT_AFTER },
    { make_pass_kad_main_reanchor (g), "*warn_function_noreturn", 1,
      PASS_POS_INSERT_AFTER }
  };
  for (auto &pass : passes)
    register_pass (&pass);
  kad_frontend_initialize ();
}

void
function_options (bool before)
{
  if (before)
    kad_prepare_function_options ();
  else
    kad_adjust_function_options ();
}

void
finish_file (FILE *output)
{
  kad_frontend_finish_bolt_origin (output);
  kad_lto_finish_native_reference (output);
}

void
leave_pass (int saved)
{
  kad_write_default (OPT_fipa_array_load_inline, saved);
}

const oe_frontend_hooks hooks = {
  initialize, function_options, kad_enter_pass, leave_pass,
  kad_frontend_lto_sections_selected, finish_file, write_tu, read_tu,
  check_decl, finish_tu, kad_frontend_apply_lto_defaults
};
}

extern "C" const oe_frontend_hooks *
kad14_oe_frontend_extension_v1 (const oe_extension_layout *host,
                                const oe_option_executor *executor)
{
  const oe_extension_layout expected
    = OE_EXTENSION_LAYOUT (oe_frontend_hooks);
  if (memcmp (&expected, host, sizeof expected) || !executor || !executor->set_default
      || !executor->set_lto_partition)
    return NULL;
  native_executor = executor;
  return &hooks;
}
