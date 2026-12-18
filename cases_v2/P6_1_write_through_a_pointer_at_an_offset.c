// Case P6_1: write through a pointer at an offset (out-of-bounds write)
// Pattern source: Juliet CWE-124
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char buf[CAP];
  char src[CAP];
  unsigned off = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(off <= CAP);
  __CPROVER_assume(n <= CAP - off);

  char *d = buf + off;
  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    d[i] = src[i];
  }
  return 0;
}
