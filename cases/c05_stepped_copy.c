// Case 5: copy in chunks of 4 (partial-chunk overflow)
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int dst[N];
  int src[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  for (i = 0; i + 4 <= n; i += 4)
    __INVARIANT__
  {
    dst[i]     = src[i];
    dst[i + 1] = src[i + 1];
    dst[i + 2] = src[i + 2];
    dst[i + 3] = src[i + 3];
  }
  return 0;
}
