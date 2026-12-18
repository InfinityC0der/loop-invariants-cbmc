// Case 7: reverse loop with an unsigned index (underflow -> huge index)
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i = n;
  while (i > 0)
    __INVARIANT__
  {
    i--;
    a[i] = 0;
  }
  return 0;
}
