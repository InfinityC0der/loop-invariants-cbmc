// Case P6_2: write index that starts at an offset (out-of-bounds write)
// Pattern source: Juliet CWE-124
#define CAP 48
unsigned nondet_uint(void);

int main(void) {
  int buf[CAP];
  int src[CAP];
  unsigned off = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(off <= CAP);
  __CPROVER_assume(n <= CAP - off);

  unsigned i;
  unsigned w = off;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    buf[w] = src[i];
    w++;
  }
  return 0;
}
