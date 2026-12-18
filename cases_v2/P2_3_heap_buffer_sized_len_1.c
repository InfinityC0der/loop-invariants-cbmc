// Case P2_3: heap buffer sized len + 1 (off-by-one write)
// Pattern source: Juliet CWE-193 (CWE-121/122)
#include <stdlib.h>
#define MAXLEN 40
unsigned nondet_uint(void);

int main(void) {
  unsigned char src[MAXLEN + 1];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= MAXLEN);

  unsigned char *dst = malloc(len + 1);
  if (!dst)
    return 0;

  unsigned k;

  for (k = 0; k != len + 1; k++)
    __INVARIANT__
  {
    dst[k] = src[k];
  }
  return 0;
}
