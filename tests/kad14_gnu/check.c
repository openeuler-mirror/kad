/* Compile this translation unit WITHOUT the tested plugin.  Expected values
   are computed independently, with explicit control flow and a wider type
   for the 32-bit operations.  No tested function is used by the oracle. */
#include "cases.h"
#include <stdio.h>
#include <inttypes.h>
#include <limits.h>
#include <string.h>

enum operation { ADD, SUB, IOR, XOR };
struct case32 { const char *name; uint32_t (*fn)(uint32_t,int); enum operation op; uint32_t k; };
struct case64 { const char *name; uint64_t (*fn)(uint64_t,int); enum operation op; uint64_t k; };
#define CODE_add ADD
#define CODE_sub SUB
#define CODE_ior IOR
#define CODE_xor XOR
#define ROW32(tag, op, suffix, c32, c64) { #tag "_" #suffix, p32_##tag##_##suffix, CODE_##tag, c32 },
#define ROW64(tag, op, suffix, c32, c64) { #tag "_" #suffix, p64_##tag##_##suffix, CODE_##tag, c64 },
static const struct case32 cases32[] = { PROBE_CASES(ROW32) };
static const struct case64 cases64[] = { PROBE_CASES(ROW64) };

static uint64_t reference(enum operation op, uint64_t a, uint64_t k, int c)
{
  if (c == 0) return a;
  switch (op) {
    case ADD: return a + k;
    case SUB: return a - k;
    case IOR: return a | k;
    case XOR: return a ^ k;
  }
  return 0;
}

static uint64_t digest = UINT64_C(1469598103934665603);
static unsigned long cases_checked;
static int equal_value(const char *name, uint64_t a, int c, uint64_t got, uint64_t want)
{
  ++cases_checked;
  if (got != want) {
    fprintf(stderr, "MISMATCH %s a=%" PRIu64 " c=%d got=%" PRIu64 " want=%" PRIu64 "\n",
            name, a, c, got, want);
    return 0;
  }
  digest = (digest ^ got) * UINT64_C(1099511628211);
  return 1;
}

static int check_input(uint64_t a, int c)
{
  size_t i;
  for (i = 0; i < sizeof(cases32)/sizeof(cases32[0]); ++i) {
    uint32_t x = (uint32_t)a;
    uint32_t want = (uint32_t)reference(cases32[i].op, x, cases32[i].k, c);
    if (!equal_value(cases32[i].name, x, c, cases32[i].fn(x,c), want)) return 0;
  }
  for (i = 0; i < sizeof(cases64)/sizeof(cases64[0]); ++i) {
    uint64_t want = reference(cases64[i].op, a, cases64[i].k, c);
    if (!equal_value(cases64[i].name, a, c, cases64[i].fn(a,c), want)) return 0;
  }
  {
    uint32_t x = (uint32_t)a;
    uint32_t w3 = x, wother, wside = x, wreverse = x;
    if (c) { w3 += 3u; wside += 8u; }
    if (c) wother = x + 8u; else wother = x + 2u;
    if (!c) wreverse += 8u;
    probe_side_effect = 0;
    if (!equal_value("negative_three",x,c,negative_three(x,c),w3)
        || !equal_value("negative_other_arm",x,c,negative_other_arm(x,c),wother)
        || !equal_value("negative_side_effect",x,c,negative_side_effect(x,c),wside)
        || !equal_value("side_effect_count",x,c,probe_side_effect,c ? 1u : 0u)
        || !equal_value("reversed_arm",x,c,reversed_arm(x,c),wreverse)) return 0;
  }
  return 1;
}

int main(void)
{
  static const uint64_t values[] = {
    0, 1, 2, 3, 7, 8, 9, UINT32_MAX, UINT32_MAX-7u,
    UINT64_C(0x7fffffff), UINT64_C(0x80000000),
    UINT64_C(0x7fffffffffffffff), UINT64_C(0x8000000000000000),
    UINT64_MAX-7u, UINT64_MAX
  };
  static const int conditions[] = { INT_MIN, -7, -1, 0, 1, 2, INT_MAX };
  size_t i, j;
  uint64_t rng = UINT64_C(0xc91065b8d147a32f);
  for (i = 0; i < sizeof(values)/sizeof(values[0]); ++i)
    for (j = 0; j < sizeof(conditions)/sizeof(conditions[0]); ++j)
      if (!check_input(values[i],conditions[j])) return 1;
  for (i = 0; i != 1000; ++i) {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    if (!check_input(rng,conditions[i % 7])) return 1;
  }
  for (i = 0; i < sizeof(values)/sizeof(values[0]); ++i) {
    unsigned n;
    uint32_t x = (uint32_t)values[i];
    for (n = 0; n <= 31; ++n) {
      /* Closed forms independent of the tested loop bodies. */
      uint32_t sum = (uint32_t)((uint64_t)x + UINT64_C(8) * n);
      uint32_t parity = x;
      if (n % 2u) parity ^= 8u;
      if (!equal_value("negative_loop",x,(int)n,negative_loop(x,n),sum)
          || !equal_value("negative_self_loop",x,(int)n,
                          negative_self_loop(x,n),parity)) return 1;
    }
  }
  for (j = 0; j < sizeof(conditions)/sizeof(conditions[0]); ++j) {
    int32_t x;
    for (x = -100; x <= 100; ++x) {
      int32_t want = x;
      if (conditions[j]) want += 8;
      if (!equal_value("negative_signed",(uint32_t)x,conditions[j],
          (uint32_t)negative_signed(x,conditions[j]),(uint32_t)want)) return 1;
    }
    /* The false arm must preserve negative zero exactly. */
    {
      double x = -0.0, want = x, got;
      uint64_t wb, gb;
      if (conditions[j]) want = x + 1.0;
      got = negative_float(x,conditions[j]);
      memcpy(&wb,&want,sizeof wb); memcpy(&gb,&got,sizeof gb);
      if (!equal_value("negative_float",0,conditions[j],gb,wb)) return 1;
    }
  }
  printf("CHECK_OK cases=%lu digest=%016" PRIx64 "\n",cases_checked,digest);
  return 0;
}
