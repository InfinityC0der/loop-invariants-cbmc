// Case P7_1: heap array of n ints (heap out-of-bounds write)
// Pattern source: Juliet CWE-131 (CWE-122)
#include <stdlib.h>
#define N 64
unsigned nondet_uint(void);

int main(void) {
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  int *a = malloc(n * sizeof(int));
  if (!a)
    return 0;

  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    a[i] = 0;
  }
  return 0;
}
