// Case P1_5: count taken from input, clamped before the loop (out-of-bounds write)
// Pattern source: Juliet CWE-805 (CWE-121/122)
#define CAP 40
unsigned nondet_uint(void);

int main(void) {
  short buf[CAP];
  unsigned count = nondet_uint();
  if (count > CAP)
    count = CAP;

  unsigned i;

  for (i = 0; i != count; i++)
    __INVARIANT__
  {
    buf[i] = (short)i;
  }
  return 0;
}
