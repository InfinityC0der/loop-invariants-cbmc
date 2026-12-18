// Case X1_1: unrolled by 2: i + 2 <= n (partial-chunk overflow)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = 0; i + 2 <= n; i += 2)
    __INVARIANT__
  {
    a[i] = 0;
    a[i + 1] = 0;
  }
  return 0;
}
