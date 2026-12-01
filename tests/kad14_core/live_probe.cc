/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kad14/decision.h"
#include <cstdio>
int main() {
  kad14::Request request; request.optimization = 2; request.use = kad14::pgo;
  const auto plan = kad14::decide(request);
  const char* state = "UNKNOWN";
  switch (plan.platform) {
    case kad14::Platform::qualified_920b: state = "QUALIFIED_920B"; break;
    case kad14::Platform::qualified_950: state = "QUALIFIED_950"; break;
    case kad14::Platform::denied: state = "DENIED"; break;
    case kad14::Platform::unknown: break;
  }
  std::printf("platform=%s scene_business=%u scene_performance=%u candidates=%u "
              "not_admitted=%u selected=%u main_obligation=%u\n", state,
              unsigned(plan.scene.business), unsigned(plan.scene.performance),
              plan.candidates, plan.not_admitted, plan.selected, unsigned(plan.main_obligation));
  return 0;
}
