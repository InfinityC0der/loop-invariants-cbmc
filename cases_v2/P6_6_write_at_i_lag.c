// Case P6_6: write at i - lag (out-of-bounds write (below 0))
// Pattern source: Juliet CWE-124
#define N 64
unsigned nondet_uint(void);

int main(void) {
  unsigned char in[N];
  unsigned char out[N];
  unsigned n = nondet_uint();
  unsigned lag = nondet_uint();
  __CPROVER_assume(n <= N);
  __CPROVER_assume(lag <= n);

  unsigned i;

  for (i = lag; i < n; i++)
    __INVARIANT__
  {
    out[i - lag] = in[i];
  }
  return 0;
}
