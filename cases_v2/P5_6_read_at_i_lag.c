// Case P5_6: read at i - lag (out-of-bounds read (below 0))
// Pattern source: Juliet CWE-127
#define N 64
unsigned nondet_uint(void);

int main(void) {
  long buf[N];
  long out[N];
  unsigned n = nondet_uint();
  unsigned lag = nondet_uint();
  __CPROVER_assume(n <= N);
  __CPROVER_assume(lag <= n);

  unsigned i;

  for (i = lag; i < n; i++)
    __INVARIANT__
  {
    out[i] = buf[i - lag];
  }
  return 0;
}
