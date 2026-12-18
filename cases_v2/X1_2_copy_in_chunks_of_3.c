// Case X1_2: copy in chunks of 3 (partial-chunk overflow)
// Pattern source: SV-COMP-style
#define N 60
unsigned nondet_uint(void);

int main(void) {
  char dst[N];
  char src[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = 0; i + 3 <= n; i += 3)
    __INVARIANT__
  {
    dst[i] = src[i];
    dst[i + 1] = src[i + 1];
    dst[i + 2] = src[i + 2];
  }
  return 0;
}
