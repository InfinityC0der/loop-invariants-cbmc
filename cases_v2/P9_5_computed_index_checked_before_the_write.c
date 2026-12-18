// Case P9_5: computed index checked before the write (out-of-bounds index)
// Pattern source: Juliet CWE-129 (CWE-121/122)
#define N 32
#define OUT 64
unsigned nondet_uint(void);

int main(void) {
  int in[N];
  int out[OUT];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  int x;
  unsigned j;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    x = in[i];
    j = i * 3;
    if (j < OUT)
      out[j] = x;
  }
  return 0;
}
