// Case X6_1: int pointer fill to an end pointer (pointer past end / misaligned)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  int *p = a;

  while (p != a + n)
    __INVARIANT__
  {
    *p = 7;
    p++;
  }
  return 0;
}
