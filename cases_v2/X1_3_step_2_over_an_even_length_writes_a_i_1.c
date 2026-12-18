// Case X1_3: step 2 over an even length, writes a[i + 1] (partial-chunk overflow)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);
  __CPROVER_assume(n % 2 == 0);

  unsigned i;

  for (i = 0; i < n; i += 2)
    __INVARIANT__
  {
    a[i] = 1;
    a[i + 1] = 2;
  }
  return 0;
}
