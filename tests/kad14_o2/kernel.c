#include "kernel.h"

/* Separate translation units keep inputs dynamic under normal optimization. */
unsigned r01_integer(unsigned a, unsigned b, unsigned x, unsigned y)
{
  if ((a < b && x != y) || (a == b && x > y))
    return x + 1u;
  return y - 1u;
}

unsigned r01_float(double a, double b, unsigned x)
{
  if (a < b)
    x += 3u;
  else if (a == b)
    x += 7u;
  else
    x -= 5u;
  return x;
}

/* Adapted from fixed b705 gcc.dg/openeuler/ifcvt-6.c.  Unsigned i/j make
   wraparound defined; the upstream misleading uint16_t typedef is removed. */
unsigned r02_nested(unsigned x, unsigned y, unsigned z, unsigned a,
                    unsigned b, unsigned c, unsigned d)
{
  unsigned i = 1, j = 1;
  if (a > b) {
    j = x;
    if (b > c) i = y; else i = z;
  } else {
    j = y;
    if (c > d) i = z;
  }
  return i * j;
}

/* Adapted from ifcvt-renaming-1.c, with defined modulo arithmetic and an
   unsigned comparison rather than signed-overflow-sensitive subtraction. */
unsigned r02_condition(unsigned x, unsigned y, unsigned z, unsigned a)
{
  if (a < 2u) {
    if (a == 0u) {
      if (x < y) x = x - y + z;
      else x = x - y;
    } else {
      if (x + y >= z) x = x + y - z;
      else x = x + y;
    }
  }
  return x;
}

/* The outer zero-test may use cbz while each arm sets CC to compute a
   Boolean value.  This targets the CCmode-destination rejection at
   insn_valid_noce_process_p, rather than assuming && is a complex RTL cmp. */
unsigned r01_boolean_arms(unsigned gate, unsigned a, unsigned b,
                          unsigned c, unsigned d)
{
  unsigned result;
  if (gate == 0u) result = a < b;
  else result = c > d;
  return result;
}

unsigned r01_float_boolean_arms(unsigned gate, double a, double b,
                                double c, double d)
{
  unsigned result;
  if (gate == 0u) result = a < b;
  else result = c >= d;
  return result;
}

/* Original signed expression and nesting from ifcvt-renaming-1.c, except
   the function name and removal of noinline.  Caller bounds x/y/z to
   [-32768,32767]; all intermediate sums/differences fit signed int32. */
int r02_upstream_signed(int x, int y, int z, int a, int b)
{
  if (a < 2) {
    if (a == 0) {
      if (x - y < 0)
        x = x - y + z;
      else
        x = x - y;
    } else {
      if (x + y >= z)
        x = x + y - z;
      else
        x = x + y;
    }
  }
  return x;
}

/* Original unsigned arguments plus signed i/j from ifcvt-6.c, without
   its misleading uint16_t typedef.  Caller supplies x/y/z <=32767;
   conversions to int and the product i*j are therefore defined. */
unsigned r02_upstream_nested(unsigned x, unsigned y, unsigned z, unsigned a,
                             unsigned b, unsigned c, unsigned d)
{
  int i = 1;
  int j = 1;
  if (a > b) {
    j = x;
    if (b > c)
      i = y;
    else
      i = z;
  } else {
    j = y;
    if (c > d)
      i = z;
  }
  return i * j;
}

volatile unsigned side_effect;
unsigned negative_volatile(unsigned a, unsigned b)
{
  if (a < b) side_effect = a + 1u;
  else side_effect = b - 1u;
  return side_effect;
}
