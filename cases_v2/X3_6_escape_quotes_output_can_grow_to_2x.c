// Case X3_6: escape quotes (output can grow to 2x) (write index outruns buffer)
// Pattern source: SV-COMP-style
#define CAP 32
unsigned nondet_uint(void);

int main(void) {
  char src[CAP];
  char dst[2 * CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= CAP);

  unsigned r;
  unsigned w = 0;

  for (r = 0; r < len; r++)
    __INVARIANT__
  {
    if (src[r] == '"') {
      dst[w] = '\\';
      w++;
    }
    dst[w] = src[r];
    w++;
  }
  return 0;
}
