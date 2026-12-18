// Case P3_5: clamped copy driven by a remaining-count (out-of-bounds write)
// Pattern source: Juliet CWE-806 (CWE-121/122)
#define DST_CAP 20
#define SRC_CAP 80
unsigned nondet_uint(void);

int main(void) {
  short dst[DST_CAP];
  short src[SRC_CAP];
  unsigned src_len = nondet_uint();
  __CPROVER_assume(src_len <= SRC_CAP);

  unsigned m = (src_len < DST_CAP) ? src_len : DST_CAP;
  unsigned i = 0;
  unsigned left = m;

  while (left > 0)
    __INVARIANT__
  {
    dst[i] = src[i];
    i++;
    left--;
  }
  return 0;
}
