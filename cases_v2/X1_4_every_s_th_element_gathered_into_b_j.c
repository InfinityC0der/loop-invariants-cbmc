// Case X1_4: every S-th element gathered into b[j] (stride index overflow)
// Pattern source: SV-COMP-style
#define S 3
#define BCAP 16
#define N 48
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  int b[BCAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  unsigned j = 0;

  for (i = 0; i < n; i += S)
    __INVARIANT__
  {
    b[j] = a[i];
    j++;
  }
  return 0;
}
