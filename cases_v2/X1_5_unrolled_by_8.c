// Case X1_5: unrolled by 8 (partial-chunk overflow)
// Pattern source: SV-COMP-style
#define N 80
unsigned nondet_uint(void);

int main(void) {
  short a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = 0; i + 8 <= n; i += 8)
    __INVARIANT__
  {
    a[i] = 0;
    a[i + 1] = 0;
    a[i + 2] = 0;
    a[i + 3] = 0;
    a[i + 4] = 0;
    a[i + 5] = 0;
    a[i + 6] = 0;
    a[i + 7] = 0;
  }
  return 0;
}
