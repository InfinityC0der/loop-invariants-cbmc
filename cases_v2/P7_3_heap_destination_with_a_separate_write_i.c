// Case P7_3: heap destination with a separate write index (heap out-of-bounds write)
// Pattern source: Juliet CWE-131 (CWE-122)
#include <stdlib.h>
#define N 32
unsigned nondet_uint(void);

int main(void) {
  double in[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  double *out = malloc(sizeof(double) * n);
  if (!out)
    return 0;

  unsigned r;
  unsigned w = 0;

  for (r = 0; r < n; r++)
    __INVARIANT__
  {
    out[w] = in[r];
    w++;
  }
  return 0;
}
