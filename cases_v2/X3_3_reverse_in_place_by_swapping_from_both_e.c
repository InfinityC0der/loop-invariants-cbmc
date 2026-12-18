// Case X3_3: reverse in place by swapping from both ends (index crosses past end)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i = 0;
  unsigned j = n;

  while (i < j)
    __INVARIANT__
  {
    j--;
    int t = a[i];
    a[i] = a[j];
    a[j] = t;
    i++;
  }
  return 0;
}
