// Case P8_3: bound checked after the read (check order) (read past buffer)
// Pattern source: Juliet CWE-170 (CWE-126)
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char s[CAP];
  unsigned max = nondet_uint();
  __CPROVER_assume(max < CAP);

  unsigned i = 0;

  while (s[i] != '\0' && i < max)
    __INVARIANT__
  {
    i++;
  }
  return 0;
}
