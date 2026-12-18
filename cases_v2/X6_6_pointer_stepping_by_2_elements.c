// Case X6_6: pointer stepping by 2 elements (partial-chunk overflow)
// Pattern source: SV-COMP-style
#define N 32
unsigned nondet_uint(void);

int main(void) {
  short a[2 * N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  short *p = a;

  while (p != a + 2 * n)
    __INVARIANT__
  {
    p[0] = 1;
    p[1] = 2;
    p += 2;
  }
  return 0;
}
