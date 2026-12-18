// Case X3_4: interleave two arrays into out[k] (output index overflow)
// Pattern source: SV-COMP-style
#define N 32
unsigned nondet_uint(void);

int main(void) {
  short a[N];
  short b[N];
  short out[2 * N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  unsigned k = 0;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    out[k] = a[i];
    k++;
    out[k] = b[i];
    k++;
  }
  return 0;
}
