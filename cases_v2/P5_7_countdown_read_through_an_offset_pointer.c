// Case P5_7: countdown read through an offset pointer (out-of-bounds read)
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
  unsigned k = n;

  while (k > 0)
    __INVARIANT__
  {
    k--;
    out[k] = s[k];
  }
  return 0;
}
