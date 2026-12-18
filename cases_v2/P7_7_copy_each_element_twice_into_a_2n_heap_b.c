// Case P7_7: copy each element twice into a 2n heap buffer (heap out-of-bounds write)
// Pattern source: Juliet CWE-131 (CWE-122)
#include <stdlib.h>
#define N 32
unsigned nondet_uint(void);

int main(void) {
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned *old = malloc(n * sizeof(unsigned));
  unsigned *nw = malloc(2 * n * sizeof(unsigned));
  if (!old || !nw)
    return 0;

  unsigned i;
  unsigned k = 0;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    nw[k] = old[i];
    k++;
    nw[k] = old[i];
    k++;
  }
  return 0;
}
