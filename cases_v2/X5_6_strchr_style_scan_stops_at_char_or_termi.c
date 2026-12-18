// Case X5_6: strchr-style scan (stops at char or terminator) (read past buffer)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char s[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len < CAP);
  char c = ':';
  s[len] = '\0';

  unsigned i = 0;

  while (s[i] != c && s[i] != '\0')
    __INVARIANT__
  {
    i++;
  }
  return 0;
}
