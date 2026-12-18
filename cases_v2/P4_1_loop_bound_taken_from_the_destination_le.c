// Case P4_1: loop bound taken from the destination length (out-of-bounds read)
// Pattern source: Juliet CWE-126
#define DST_CAP 100
#define SRC_CAP 100
unsigned nondet_uint(void);

int main(void) {
  char dst[DST_CAP];
  char src[SRC_CAP];
  unsigned dst_len = nondet_uint();
  unsigned src_len = nondet_uint();
  __CPROVER_assume(src_len <= SRC_CAP);
  __CPROVER_assume(dst_len <= DST_CAP);
  __CPROVER_assume(dst_len <= src_len);

  unsigned i;

  for (i = 0; i != dst_len; i++)
    __INVARIANT__
  {
    dst[i] = src[i];
  }
  return 0;
}
