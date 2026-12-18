// Case P3_6: clamped copy from a start offset in the source (out-of-bounds read/write)
// Pattern source: Juliet CWE-806 (CWE-121/122)
#define DST_CAP 32
#define SRC_CAP 96
unsigned nondet_uint(void);

int main(void) {
  unsigned dst[DST_CAP];
  unsigned src[SRC_CAP];
  unsigned start = nondet_uint();
  unsigned src_len = nondet_uint();
  __CPROVER_assume(start <= SRC_CAP);
  __CPROVER_assume(src_len <= SRC_CAP - start);

  unsigned m = (src_len < DST_CAP) ? src_len : DST_CAP;
  unsigned i;

  for (i = 0; i != m; i++)
    __INVARIANT__
  {
    dst[i] = src[start + i];
  }
  return 0;
}
