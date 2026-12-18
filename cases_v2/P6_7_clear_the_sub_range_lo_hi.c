// Case P6_7: clear the sub-range [lo, hi) (out-of-bounds write)
// Pattern source: Juliet CWE-124
#define CAP 100
unsigned nondet_uint(void);

int main(void) {
  long buf[CAP];
  unsigned lo = nondet_uint();
  unsigned hi = nondet_uint();
  __CPROVER_assume(hi <= CAP);
  __CPROVER_assume(lo <= hi);

  unsigned i;

  for (i = lo; i != hi; i++)
    __INVARIANT__
  {
    buf[i] = 0;
  }
  return 0;
}
