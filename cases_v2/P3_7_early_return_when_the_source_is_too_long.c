// Case P3_7: early return when the source is too long (out-of-bounds write)
// Pattern source: Juliet CWE-806 (CWE-121/122)
#define DST_CAP 40
#define SRC_CAP 80
unsigned nondet_uint(void);

int main(void) {
  double dst[DST_CAP];
  double src[SRC_CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= SRC_CAP);
  if (n > DST_CAP)
    return 0;

  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    dst[i] = src[i];
  }
  return 0;
}
