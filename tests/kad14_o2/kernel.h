#ifndef KAD14_O2_KERNEL_H
#define KAD14_O2_KERNEL_H
#ifdef __cplusplus
extern "C" {
#endif
unsigned r01_integer(unsigned, unsigned, unsigned, unsigned);
unsigned r01_float(double, double, unsigned);
unsigned r02_nested(unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned);
unsigned r02_condition(unsigned, unsigned, unsigned, unsigned);
unsigned r01_boolean_arms(unsigned, unsigned, unsigned, unsigned, unsigned);
unsigned r01_float_boolean_arms(unsigned, double, double, double, double);
int r02_upstream_signed(int, int, int, int, int);
unsigned r02_upstream_nested(unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned);
extern volatile unsigned side_effect;
unsigned negative_volatile(unsigned, unsigned);
#ifdef __cplusplus
}
#endif
#endif
