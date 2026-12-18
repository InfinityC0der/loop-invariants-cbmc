// Case X2_2: for loop from n down to 1, writes a[i - 1] (unsigned underflow)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  long a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = n; i > 0; i--)
    __INVARIANT__
  {
    a[i - 1] = 0;
  }
  return 0;
}
