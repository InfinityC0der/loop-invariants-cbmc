// Case X3_2: merge two inputs into one output (output index overflow)
// Pattern source: SV-COMP-style
#define NA 16
#define NB 16
unsigned nondet_uint(void);

int main(void) {
  int a[NA];
  int b[NB];
  int out[NA + NB];
  unsigned na = nondet_uint();
  unsigned nb = nondet_uint();
  __CPROVER_assume(na <= NA);
  __CPROVER_assume(nb <= NB);

  unsigned i = 0;
  unsigned j = 0;
  unsigned k = 0;

  while (i < na && j < nb)
    __INVARIANT__
  {
    if (a[i] <= b[j]) {
      out[k] = a[i];
      i++;
    } else {
      out[k] = b[j];
      j++;
    }
    k++;
  }
  return 0;
}
