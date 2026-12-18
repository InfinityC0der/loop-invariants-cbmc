// Case P6_4: signed offset write (out-of-bounds write)
// Pattern source: Juliet CWE-124
#define CAP 40
unsigned nondet_uint(void);
int nondet_int(void);

int main(void) {
  short buf[CAP];
  short src[CAP];
  int off = nondet_int();
  int n = nondet_int();
  __CPROVER_assume(off >= 0 && off <= CAP);
  __CPROVER_assume(n >= 0 && n <= CAP - off);

  int i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    buf[off + i] = src[i];
  }
  return 0;
}
