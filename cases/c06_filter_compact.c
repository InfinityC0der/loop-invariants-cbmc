// Case 6: filter positives into dst with a separate write index (write index outruns buffer)
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int src[N];
  int dst[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  unsigned j = 0;
  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    if (src[i] > 0) {
      dst[j] = src[i];
      j++;
    }
  }
  return 0;
}
