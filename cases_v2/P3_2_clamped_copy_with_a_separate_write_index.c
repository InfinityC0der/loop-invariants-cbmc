// Case P3_2: clamped copy with a separate write index (out-of-bounds write)
// Pattern source: Juliet CWE-806 (CWE-121/122)
#define DST_CAP 16
#define SRC_CAP 64
unsigned nondet_uint(void);

int main(void) {
  int dst[DST_CAP];
  int src[SRC_CAP];
  unsigned src_len = nondet_uint();
  __CPROVER_assume(src_len <= SRC_CAP);

  unsigned m = (src_len < DST_CAP) ? src_len : DST_CAP;
  unsigned r;
  unsigned w = 0;

  for (r = 0; r < m; r++)
    __INVARIANT__
  {
    dst[w] = src[r];
    w++;
  }
  return 0;
}
