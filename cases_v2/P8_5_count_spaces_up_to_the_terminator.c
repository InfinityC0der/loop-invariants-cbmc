// Case P8_5: count spaces up to the terminator (read past buffer)
// Pattern source: Juliet CWE-170 (CWE-126)
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char s[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len < CAP);
  s[len] = '\0';

  unsigned p = 0;
  unsigned spaces = 0;

  while (s[p] != '\0')
    __INVARIANT__
  {
    if (s[p] == ' ')
      spaces++;
    p++;
  }
  return 0;
}
