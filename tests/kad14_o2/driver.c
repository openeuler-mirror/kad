#include "kernel.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

/* This TU is compiled separately at O0 and never profiled or linked with LTO.
   Reference expressions are independent of the candidate branch structure. */
static unsigned random_word(uint32_t *s)
{
  *s = *s * UINT32_C(1664525) + UINT32_C(1013904223);
  return (unsigned)*s;
}
static int check_signed(int x, int y, int z, int a)
{
  /* Wider arithmetic and a flat selection form independently check the
     upstream signed body.  No conversion below can overflow int32. */
  int64_t delta = (int64_t)x - y;
  int64_t sum = (int64_t)x + y;
  int64_t expected = a >= 2 ? x
    : a == 0 ? delta + (delta < 0 ? z : 0)
    : sum - (sum >= z ? z : 0);
  return r02_upstream_signed(x,y,z,a,0) != expected;
}
static int check(unsigned x, unsigned y, unsigned z, unsigned a,
                 unsigned b, unsigned c, unsigned d)
{
  unsigned mask = 0u - (unsigned)((a < b && x != y) || (a == b && x > y));
  unsigned expect = ((x + 1u) & mask) | ((y - 1u) & ~mask);
  unsigned i = a > b ? (b > c ? y : z) : (c > d ? z : 1u);
  unsigned j = a > b ? x : y;
  unsigned sum = x + y;
  unsigned ref = a >= 2u ? x : a == 0u ? x - y + (x < y ? z : 0u)
                                         : sum - (sum >= z ? z : 0u);
  if (r01_integer(a,b,x,y) != expect || r02_nested(x,y,z,a,b,c,d) != i*j
      || r02_condition(x,y,z,a) != ref) return 1;
  if (r01_boolean_arms(a,x,y,c,d) != (a == 0u ? x < y : c > d)) return 3;
  {
    unsigned sx=x & 32767u, sy=y & 32767u, sz=z & 32767u;
    int64_t si=a > b ? (b > c ? sy : sz) : (c > d ? sz : 1u);
    int64_t sj=a > b ? sx : sy;
    if (r02_upstream_nested(sx,sy,sz,a,b,c,d) != (unsigned)(si*sj)) return 4;
  }
  if (check_signed((int)(x & 65535u)-32768, (int)(y & 65535u)-32768,
                   (int)(z & 65535u)-32768, (int)(a % 5u)-1)) return 5;
  side_effect = 0x12345678u;
  expect = a < b ? a + 1u : b - 1u;
  if (negative_volatile(a,b) != expect || side_effect != expect) return 2;
  return 0;
}
int main(int argc, char **argv)
{
  uint32_t state = argc > 1 && strcmp(argv[1], "train") == 0
                   ? UINT32_C(9) : UINT32_C(0x10203040);
  static const unsigned edge[] = {0u,1u,2u,3u,0x7fffffffu,0x80000000u,UINT_MAX};
  static const int signed_edge[] = {-32768,-32767,-1,0,1,32766,32767};
  static const uint64_t fp_bits[] = {
    UINT64_C(0), UINT64_C(0x8000000000000000),
    UINT64_C(0x3ff0000000000000), UINT64_C(0xbff0000000000000),
    UINT64_C(0x7ff0000000000000), UINT64_C(0xfff0000000000000),
    UINT64_C(0x7ff8000000000001), UINT64_C(1), UINT64_C(0x0010000000000000)
  };
  unsigned n, k, m;
  if (sizeof(unsigned) != 4 || sizeof(double) != 8) return 99;
  for (n=0; n<100000; ++n) {
    unsigned x=random_word(&state), y=random_word(&state), z=random_word(&state);
    unsigned a=random_word(&state), b=random_word(&state);
    unsigned c=random_word(&state), d=random_word(&state);
    /* Exercise both paths of the small dispatch in r02_condition. */
    if (n % 2u == 0u) a = n % 3u;
    if (check(x,y,z,a,b,c,d)) return 1;
  }
  for (n=0; n<7; ++n) for (k=0; k<7; ++k) for (m=0; m<7; ++m)
    if (check(edge[n],edge[k],edge[m],n%3u,k,m,n)) return 2;
  for (n=0; n<7; ++n) for (k=0; k<7; ++k) for (m=0; m<7; ++m) {
    int a;
    for (a=-1; a<=3; ++a)
      if (check_signed(signed_edge[n],signed_edge[k],signed_edge[m],a)) return 4;
  }
  for (n=0; n<9; ++n) for (k=0; k<9; ++k) {
    double a,b;
    memcpy(&a,&fp_bits[n],8); memcpy(&b,&fp_bits[k],8);
    for (m=0; m<7; ++m) {
      unsigned x=edge[m];
      unsigned expected=x + (a < b ? 3u : a == b ? 7u : (0u-5u));
      if (r01_float(a,b,x) != expected) return 3;
      if (r01_float_boolean_arms(m%3u,a,b,b,a)
          != (unsigned)(m%3u == 0u ? a < b : b >= a)) return 5;
    }
  }
  puts("CORRECT");
  return 0;
}
