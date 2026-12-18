// Case P9_2: table lookup with the index clamped (out-of-bounds index)
// Pattern source: Juliet CWE-129 (CWE-121/122)
#define N 48
#define TBL 10
unsigned nondet_uint(void);

int main(void) {
  unsigned codes[N];
  int table[TBL];
  int out[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    unsigned idx = codes[i];
    if (idx >= TBL)
      idx = TBL - 1;
    out[i] = table[idx];
  }
  return 0;
}
