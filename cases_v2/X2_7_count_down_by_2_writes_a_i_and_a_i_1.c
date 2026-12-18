// Case X2_7: count down by 2, writes a[i] and a[i + 1] (unsigned underflow)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  short a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i = n;

  while (i >= 2)
    __INVARIANT__
  {
    i -= 2;
    a[i] = 0;
    a[i + 1] = 0;
  }
  return 0;
}
