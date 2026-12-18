// Case P9_1: histogram with a range check on the bin (out-of-bounds index)
// Pattern source: Juliet CWE-129 (CWE-121/122)
#define N 64
#define BINS 16
unsigned nondet_uint(void);

int main(void) {
  unsigned data[N];
  unsigned hist[BINS];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  unsigned v;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    v = data[i];
    if (v < BINS)
      hist[v]++;
  }
  return 0;
}
