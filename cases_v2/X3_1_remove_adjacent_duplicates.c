// Case X3_1: remove adjacent duplicates (write index outruns buffer)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  int b[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  unsigned j = 0;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    if (i == 0 || a[i] != a[i - 1]) {
      b[j] = a[i];
      j++;
    }
  }
  return 0;
}
