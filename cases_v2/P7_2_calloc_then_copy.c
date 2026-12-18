// Case P7_2: calloc then copy (heap out-of-bounds write)
// Pattern source: Juliet CWE-131 (CWE-122)
#include <stdlib.h>
#define N 48
unsigned nondet_uint(void);

int main(void) {
  long src[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  long *a = calloc(n, sizeof(long));
  if (!a)
    return 0;

  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    a[i] = src[i];
  }
  return 0;
}
