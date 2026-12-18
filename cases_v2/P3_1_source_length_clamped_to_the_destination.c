// Case P3_1: source length clamped to the destination size (out-of-bounds write)
// Pattern source: Juliet CWE-806 (CWE-121/122)
#define DST_CAP 50
#define SRC_CAP 100
unsigned nondet_uint(void);

int main(void) {
  char dst[DST_CAP];
  char src[SRC_CAP];
  unsigned src_len = nondet_uint();
  __CPROVER_assume(src_len <= SRC_CAP);

  unsigned m = src_len;
  if (m > DST_CAP)
    m = DST_CAP;

  unsigned i;

  for (i = 0; i != m; i++)
    __INVARIANT__
  {
    dst[i] = src[i];
  }
  return 0;
}
