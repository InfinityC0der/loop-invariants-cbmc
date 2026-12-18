// Case P5_1: read through a pointer at an offset (out-of-bounds read)
// Pattern source: Juliet CWE-127
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char buf[CAP];
  char out[CAP];
  unsigned off = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(off <= CAP);
  __CPROVER_assume(n <= CAP - off);

  const char *s = buf + off;
  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    out[i] = s[i];
  }
  return 0;
}
