// Case P2_1: strcpy-style copy up to the terminator (off-by-one write)
// Pattern source: Juliet CWE-193 (CWE-121/122)
#define MAXLEN 31
unsigned nondet_uint(void);

int main(void) {
  char src[MAXLEN + 1];
  char dst[MAXLEN + 1];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= MAXLEN);
  src[len] = '\0';

  unsigned i = 0;

  while (src[i] != '\0')
    __INVARIANT__
  {
    dst[i] = src[i];
    i++;
  }
  dst[i] = '\0';
  return 0;
}
