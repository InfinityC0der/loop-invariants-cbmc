// Case P8_2: strlen with the terminator at s[len] (read past buffer)
// Pattern source: Juliet CWE-170 (CWE-126)
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char s[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len < CAP);
  s[len] = '\0';

  unsigned k = 0;

  while (s[k] != '\0')
    __INVARIANT__
  {
    k++;
  }
  return 0;
}
