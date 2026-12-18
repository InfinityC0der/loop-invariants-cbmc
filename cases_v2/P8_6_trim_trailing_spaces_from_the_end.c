// Case P8_6: trim trailing spaces from the end (read below buffer)
// Pattern source: Juliet CWE-170 (CWE-126)
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char s[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= CAP);

  unsigned i = len;

  while (i > 0 && s[i - 1] == ' ')
    __INVARIANT__
  {
    i--;
  }
  return 0;
}
