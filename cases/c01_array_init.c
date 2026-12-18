// Case 1: array init (out-of-bounds write)
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    a[i] = 0;
  }
  return 0;
}
