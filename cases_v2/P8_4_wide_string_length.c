// Case P8_4: wide-string length (read past buffer)
// Pattern source: Juliet CWE-170 (CWE-126)
#include <stddef.h>
#define CAP 32
unsigned nondet_uint(void);

int main(void) {
  wchar_t s[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len < CAP);
  s[len] = L'\0';

  unsigned k = 0;

  while (s[k] != L'\0')
    __INVARIANT__
  {
    k++;
  }
  return 0;
}
