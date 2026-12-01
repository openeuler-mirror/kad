/* SPDX-License-Identifier: GPL-3.0-or-later  */
#ifndef GCC_KAD_ADAPTER_H
#define GCC_KAD_ADAPTER_H
#include "kad-guard-abi.h"
extern void kad_frontend_initialize ();
extern void kad_prepare_function_options ();
extern void kad_adjust_function_options ();
extern const KadGuardTextV1 *kad_frontend_guard ();
extern const KadGuardTextCompatV1 *
kad_frontend_guard_compat (const KadGuardTextV1 *);
extern bool kad_frontend_selected ();
extern bool kad_frontend_lto_validated ();
extern void kad_frontend_record_origins ();
extern void kad_frontend_note_ordinary_lto ();
extern void kad_frontend_apply_lto_defaults ();
extern bool kad_auto_bolt_selected ();
extern bool kad_auto_bolt_metadata_allowed (bool);

class opt_pass;
extern bool kad_write_default (unsigned, int, const char * = NULL);
extern bool kad_write_partition (int);
#endif

extern void kad_frontend_record_bolt_origin (unsigned);

extern void kad_frontend_note_bolt_function (const char *);
extern void kad_frontend_finish_bolt_origin (FILE *);

/* Preserve native link-global section settings from selected producers.  */
extern bool kad_frontend_lto_sections_selected ();
