// Case P2_2: copy len + 1 characters (string plus terminator) (off-by-one write)
// Pattern source: Juliet CWE-193 (CWE-121/122)
#define MAXLEN 63
unsigned nondet_uint(void);

int main(void) {
  char src[MAXLEN + 1];
  char dst[MAXLEN + 1];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= MAXLEN);

  unsigned i;

  for (i = 0; i != len + 1; i++)
    __INVARIANT__
  {
    dst[i] = src[i];
  }
  return 0;
}
