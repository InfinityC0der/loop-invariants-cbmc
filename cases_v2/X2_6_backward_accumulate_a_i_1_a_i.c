// Case X2_6: backward accumulate a[i - 1] += a[i] (out-of-bounds read/write)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  unsigned a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n >= 1 && n <= N);

  unsigned i;

  for (i = n - 1; i > 0; i--)
    __INVARIANT__
  {
    a[i - 1] += a[i];
  }
  return 0;
}
