// Case P2_4: wide-string copy up to the terminator (off-by-one write)
// Pattern source: Juliet CWE-193 (CWE-121/122)
#include <stddef.h>
#define MAXLEN 20
unsigned nondet_uint(void);

int main(void) {
  wchar_t src[MAXLEN + 1];
  wchar_t dst[MAXLEN + 1];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= MAXLEN);
  src[len] = L'\0';

  unsigned i = 0;

  while (src[i] != L'\0')
    __INVARIANT__
  {
    dst[i] = src[i];
    i++;
  }
  dst[i] = L'\0';
  return 0;
}
