/* SPDX-License-Identifier: GPL-3.0-or-later  */
#ifndef GCC_KAD_MAIN_H
#define GCC_KAD_MAIN_H

/* Native entry pass factories are declared in tree-pass.h. */

/* Return true for a declaration carrying a known entry or guard role. */
extern bool kad_main_known_role_p (tree);
/* The main definition requires a function origin. The artificial external
   guard declaration is created after origins have been recorded. */
extern bool kad_main_origin_required_p (tree);
/* Return true if the LTO input contains the protected IR entry definition. */
extern bool kad_main_has_protected_definition ();

#endif
