// Case P4_7: sliding window of width W (out-of-bounds read)
// Pattern source: Juliet CWE-126
#define N 64
#define W 3
unsigned nondet_uint(void);

int main(void) {
  unsigned long in[N];
  unsigned long out[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = 0; i + W <= n; i++)
    __INVARIANT__
  {
    out[i] = in[i] + in[i + 1] + in[i + 2];
  }
  return 0;
}
