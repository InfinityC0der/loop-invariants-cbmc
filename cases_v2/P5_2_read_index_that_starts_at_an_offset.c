// Case P5_2: read index that starts at an offset (out-of-bounds read)
// Pattern source: Juliet CWE-127
#define CAP 48
unsigned nondet_uint(void);

int main(void) {
  int buf[CAP];
  int out[CAP];
  unsigned off = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(off <= CAP);
  __CPROVER_assume(n <= CAP - off);

  unsigned i;
  unsigned r = off;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    out[i] = buf[r];
    r++;
  }
  return 0;
}
