// Case P5_4: signed offset and signed index (out-of-bounds read)
// Pattern source: Juliet CWE-127
#define CAP 40
unsigned nondet_uint(void);
int nondet_int(void);

int main(void) {
  short buf[CAP];
  short out[CAP];
  int off = nondet_int();
  int n = nondet_int();
  __CPROVER_assume(off >= 0 && off <= CAP);
  __CPROVER_assume(n >= 0 && n <= CAP - off);

  int i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    out[i] = buf[off + i];
  }
  return 0;
}
