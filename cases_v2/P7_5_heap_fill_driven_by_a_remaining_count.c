// Case P7_5: heap fill driven by a remaining-count (heap out-of-bounds write)
// Pattern source: Juliet CWE-131 (CWE-122)
#include <stdlib.h>
#define N 40
unsigned nondet_uint(void);

int main(void) {
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  short *buf = malloc(n * sizeof(short));
  if (!buf)
    return 0;

  unsigned i = 0;
  unsigned left = n;

  while (left > 0)
    __INVARIANT__
  {
    buf[i] = 1;
    i++;
    left--;
  }
  return 0;
}
