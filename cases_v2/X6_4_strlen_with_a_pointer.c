// Case X6_4: strlen with a pointer (read past buffer)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char s[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len < CAP);
  s[len] = '\0';

  const char *p = s;

  while (*p != '\0')
    __INVARIANT__
  {
    p++;
  }
  return 0;
}
