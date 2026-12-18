// Case P1_1: fixed-count copy with != loop test (out-of-bounds write)
// Pattern source: Juliet CWE-805 (CWE-121/122)
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int dst[N];
  int src[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    dst[i] = src[i];
  }
  return 0;
}
