// Case X4_3: diagonal of a square matrix (flattened index overflow)
// Pattern source: SV-COMP-style
#define DIM 8
unsigned nondet_uint(void);

int main(void) {
  double m[DIM * DIM];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= DIM);

  unsigned i;
  unsigned d = 0;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    m[d] = 1.0;
    d += DIM + 1;
  }
  return 0;
}
