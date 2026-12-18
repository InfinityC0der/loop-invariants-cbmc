// Case P7_4: heap array of structs (heap out-of-bounds write)
// Pattern source: Juliet CWE-131 (CWE-122)
#include <stdlib.h>
#define N 32
unsigned nondet_uint(void);

struct rec {
  unsigned id;
  int val;
};

int main(void) {
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  struct rec *recs = malloc(n * sizeof(struct rec));
  if (!recs)
    return 0;

  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    recs[i] = (struct rec){ i, 0 };
  }
  return 0;
}
