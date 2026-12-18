// Case X5_7: find the first value above a limit (read past buffer)
// Pattern source: SV-COMP-style
#define N 40
unsigned nondet_uint(void);

int main(void) {
  double v[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);
  double limit = 100.0;

  unsigned pos = N;
  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    if (v[i] > limit) {
      pos = i;
      break;
    }
  }
  return 0;
}
