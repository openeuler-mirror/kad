/* SPDX-License-Identifier: GPL-3.0-or-later */
namespace {
bool pgo_generate_requested() {
  bool on = false;
  for (unsigned i=0; i<save_decoded_options_count; ++i) {
    if (save_decoded_options[i].opt_index == OPT_fprofile_generate)
      on = save_decoded_options[i].value != 0;
    else if (save_decoded_options[i].opt_index == OPT_fprofile_generate_) on = true;
  }
  return on;
}
KadGnuFrontendRequestV1 request_facts() {
  KadGnuFrontendRequestV1 r = {};
  r.size = sizeof r; r.abi_version = 1;
  r.frontend.size = sizeof r.frontend; r.frontend.abi_version = 3;
  auto &f = r.frontend;
  // gfc_post_options changes the base name for the selected language standard.
  // Keep other frontends (including lto1) distinct from admitted Fortran.
  const bool fortran = !strcmp(lang_hooks.name,"GNU Fortran")
    || !strcmp(lang_hooks.name,"GNU Fortran2003")
    || !strcmp(lang_hooks.name,"GNU Fortran2008");
  f.language = !strncmp(lang_hooks.name,"GNU C++",7) ? 1 : !strncmp(lang_hooks.name,"GNU C",5) ? 0 : fortran ? 3 : 2;
  f.optimization = optimize; f.size_mode = optimize_size != 0;
  f.automatic_off = automatic_off;
  f.output_allows_auto = !flag_syntax_only && !flag_preprocess_only && (!flag_pic || flag_pie) && !flag_ltrans && !flag_wpa;
  f.native_lp64_le = POINTER_SIZE == 64 && LONG_TYPE_SIZE == 64 && !BYTES_BIG_ENDIAN && sizeof(void*) == 8;
  f.lto = flag_lto != nullptr || in_lto_p || flag_ltrans || flag_wpa;
  if (pgo_generate_requested() && (profile_arc_flag || flag_profile_values)) f.generate |= 1;
  if (flag_profile_use) f.use |= 1;
  if (flag_auto_profile) f.use |= 8;
  if (flag_branch_probabilities && !f.use) f.use |= 32;
  f.standalone_arcs_or_values = !f.generate && (profile_arc_flag || flag_profile_values);
  f.coverage = flag_test_coverage || condition_coverage_flag || flag_sanitize_coverage;
  f.unknown_profiling = profile_flag != 0;
  r.ifcvt_value = ifcvt;
  if (diagnostics) fprintf(stderr,"KAD14_GNU facts O=%u size=%u native=%u lto=%u generate=%u use=%u language=%u\n", f.optimization,f.size_mode,f.native_lp64_le,f.lto,f.generate,f.use,f.language);
  return r;
}
}
