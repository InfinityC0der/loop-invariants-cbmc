// Case P6_3: shift right by one to insert at the front (out-of-bounds write)
// Pattern source: Juliet CWE-124
#define CAP 32
unsigned nondet_uint(void);

int main(void) {
  char buf[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len < CAP);

  unsigned i;

  for (i = len; i > 0; i--)
    __INVARIANT__
  {
    buf[i] = buf[i - 1];
  }
  buf[0] = 'x';
  return 0;
}
