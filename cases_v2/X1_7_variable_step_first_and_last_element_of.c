// Case X1_7: variable step, first and last element of each chunk (partial-chunk overflow)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  unsigned step = nondet_uint();
  __CPROVER_assume(n <= N);
  __CPROVER_assume(step >= 1 && step <= 8);

  unsigned i;

  for (i = 0; i + step <= n; i += step)
    __INVARIANT__
  {
    a[i] = 0;
    a[i + step - 1] = 1;
  }
  return 0;
}
