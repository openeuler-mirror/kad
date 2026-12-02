/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "kad14/decision.h"
#include "list-model-weights.h"
#include <cstring>

namespace kad14 {
inline bool matching_target_option(const Request& request) noexcept {
  return !std::strcmp(request.march, "native") || !std::strcmp(request.mcpu, "native")
    || !std::strcmp(request.mcpu, "hip09") || !std::strcmp(request.mcpu, "hip12");
}

// Return one classification per compiler invocation.
inline bool invocation_applicable(Platform platform, const Request& request) noexcept {
  const bool c_or_cxx = request.language == Language::c || request.language == Language::cxx;
  const bool features[] = {
    qualified_host(platform), request.family == Family::gnu,
    c_or_cxx, request.language == Language::fortran,
    !request.optimize_size && request.optimization == 2,
    !request.optimize_size && request.optimization == 3,
    matching_target_option(request), bool((request.generate | request.use) & cfgo),
    bool((request.generate | request.use | request.prepare) & (cs | bolt))
  };
  static_assert(sizeof features / sizeof *features == sizeof model::w1 / sizeof *model::w1);
  double logit = model::b2;
  for (unsigned j = 0; j < sizeof model::w2 / sizeof *model::w2; ++j) {
    double hidden = model::b1[j];
    for (unsigned i = 0; i < sizeof features / sizeof *features; ++i)
      if (features[i]) hidden += model::w1[i][j];
    if (hidden > 0) logit += hidden * model::w2[j];
  }
  return logit > 0;
}
}
