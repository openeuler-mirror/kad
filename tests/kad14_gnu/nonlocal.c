/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <setjmp.h>

static jmp_buf return_point;

static void resume_caller(void)
{
  longjmp(return_point, 3);
}

int main(void)
{
  switch (setjmp(return_point)) {
  case 0:
    resume_caller();
    return 1;
  case 3:
    return 0;
  default:
    return 2;
  }
}
