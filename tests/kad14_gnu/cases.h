#ifndef KAD_IFCVT_PROBE_CASES_H
#define KAD_IFCVT_PROBE_CASES_H
#include <stdint.h>

/* Shared by C and C++ builds; no target or platform classification. */
#define PROBE_CASES(X) \
 X(add, +, 1, 1u, UINT64_C(1)) \
 X(sub, -, 1, 1u, UINT64_C(1)) \
 X(ior, |, 1, 1u, UINT64_C(1)) \
 X(xor, ^, 1, 1u, UINT64_C(1)) \
 X(add, +, 8, 8u, UINT64_C(8)) \
 X(sub, -, 8, 8u, UINT64_C(8)) \
 X(ior, |, 8, 8u, UINT64_C(8)) \
 X(xor, ^, 8, 8u, UINT64_C(8)) \
 X(add, +, high, UINT32_C(0x80000000), UINT64_C(0x8000000000000000)) \
 X(sub, -, high, UINT32_C(0x80000000), UINT64_C(0x8000000000000000)) \
 X(ior, |, high, UINT32_C(0x80000000), UINT64_C(0x8000000000000000)) \
 X(xor, ^, high, UINT32_C(0x80000000), UINT64_C(0x8000000000000000))

#define DECLARE(tag, op, suffix, c32, c64) \
 uint32_t p32_##tag##_##suffix(uint32_t, int); \
 uint64_t p64_##tag##_##suffix(uint64_t, int);
PROBE_CASES(DECLARE)
#undef DECLARE

uint32_t negative_three(uint32_t, int);
uint32_t negative_other_arm(uint32_t, int);
uint32_t negative_side_effect(uint32_t, int);
int32_t negative_signed(int32_t, int);
double negative_float(double, int);
uint32_t reversed_arm(uint32_t, int);
uint32_t negative_loop(uint32_t, unsigned);
uint32_t negative_self_loop(uint32_t, unsigned);
extern volatile unsigned probe_side_effect;
#endif
