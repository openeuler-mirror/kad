#include "cases.h"
#define ATTR __attribute__((noinline, noclone))
#define DEFINE(tag, op, suffix, c32, c64) \
 ATTR uint32_t p32_##tag##_##suffix(uint32_t a, int c) \
 { return c ? (a op (c32)) : a; } \
 ATTR uint64_t p64_##tag##_##suffix(uint64_t a, int c) \
 { return c ? (a op (c64)) : a; }
PROBE_CASES(DEFINE)
#undef DEFINE

ATTR uint32_t negative_three(uint32_t a, int c) { return c ? a + 3u : a; }
ATTR uint32_t negative_other_arm(uint32_t a, int c) { return c ? a + 8u : a + 2u; }
volatile unsigned probe_side_effect;
ATTR uint32_t negative_side_effect(uint32_t a, int c)
{ if (c) { ++probe_side_effect; return a + 8u; } return a; }
ATTR int32_t negative_signed(int32_t a, int c) { return c ? a + 8 : a; }
ATTR double negative_float(double a, int c) { return c ? a + 1.0 : a; }
/* Positive reversed orientation: transformation must invert the condition. */
ATTR uint32_t reversed_arm(uint32_t a, int c) { return c ? a : a + 8u; }
/* Loop PHIs are not the three-distinct-block triangle accepted by the probe.
   The bounded counts in check.c make these ordinary defined computations. */
ATTR uint32_t negative_loop(uint32_t a, unsigned n)
{ while (n) { a += 8u; --n; } return a; }
ATTR uint32_t negative_self_loop(uint32_t a, unsigned n)
{ if (!n) return a; do { a ^= 8u; } while (--n); return a; }
