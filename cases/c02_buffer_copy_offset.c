// Case 2: copy into a buffer at an offset (out-of-bounds read/write)
#define DST_CAP 128
#define SRC_CAP 64
unsigned nondet_uint(void);

int main(void) {
  char dst[DST_CAP];
  char src[SRC_CAP];
  unsigned off = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= SRC_CAP);
  __CPROVER_assume(off <= DST_CAP);
  __CPROVER_assume(off + n <= DST_CAP);

  unsigned i;
  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    dst[off + i] = src[i];
  }
  return 0;
}
