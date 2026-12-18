// Case P4_5: element-wise add bounded by the shorter input (out-of-bounds read)
// Pattern source: Juliet CWE-126
#define A_CAP 30
#define B_CAP 50
unsigned nondet_uint(void);

int main(void) {
  short a[A_CAP];
  short b[B_CAP];
  short c[A_CAP];
  unsigned la = nondet_uint();
  unsigned lb = nondet_uint();
  __CPROVER_assume(la <= A_CAP);
  __CPROVER_assume(lb <= B_CAP);

  unsigned n = (la < lb) ? la : lb;
  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    c[i] = a[i] + b[i];
  }
  return 0;
}
