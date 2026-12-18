// Case P2_5: copy, then write the terminator at dst[len] (off-by-one write)
// Pattern source: Juliet CWE-193 (CWE-121/122)
#define MAXLEN 48
unsigned nondet_uint(void);

int main(void) {
  char src[MAXLEN];
  char dst[MAXLEN + 1];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= MAXLEN);

  unsigned i;

  for (i = 0; i != len; i++)
    __INVARIANT__
  {
    dst[i] = src[i];
  }
  dst[len] = '\0';
  return 0;
}
