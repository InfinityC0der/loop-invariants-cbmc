// Case P7_6: heap array with a sentinel slot at a[n] (heap out-of-bounds read)
// Pattern source: Juliet CWE-131 (CWE-122)
#include <stdlib.h>
#define N 32
unsigned nondet_uint(void);

int main(void) {
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  int *a = malloc((n + 1) * sizeof(int));
  if (!a)
    return 0;
  a[n] = -1;

  unsigned i = 0;

  while (a[i] != -1)
    __INVARIANT__
  {
    i++;
  }
  return 0;
}
