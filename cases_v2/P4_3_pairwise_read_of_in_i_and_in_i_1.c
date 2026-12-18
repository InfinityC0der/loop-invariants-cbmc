// Case P4_3: pairwise read of in[i] and in[i + 1] (out-of-bounds read)
// Pattern source: Juliet CWE-126
#define N 64
unsigned nondet_uint(void);

int main(void) {
  unsigned in[N];
  unsigned out[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = 0; i + 1 < n; i++)
    __INVARIANT__
  {
    out[i] = in[i] + in[i + 1];
  }
  return 0;
}
