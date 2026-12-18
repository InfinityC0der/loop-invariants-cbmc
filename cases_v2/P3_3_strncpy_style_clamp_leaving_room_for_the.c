// Case P3_3: strncpy-style clamp leaving room for the terminator (off-by-one write)
// Pattern source: Juliet CWE-806 (CWE-121/122)
#define DST_CAP 32
#define SRC_CAP 128
unsigned nondet_uint(void);

int main(void) {
  char dst[DST_CAP];
  char src[SRC_CAP];
  unsigned src_len = nondet_uint();
  __CPROVER_assume(src_len <= SRC_CAP);

  unsigned m = (src_len < DST_CAP - 1) ? src_len : DST_CAP - 1;
  unsigned i;

  for (i = 0; i != m; i++)
    __INVARIANT__
  {
    dst[i] = src[i];
  }
  dst[m] = '\0';
  return 0;
}
