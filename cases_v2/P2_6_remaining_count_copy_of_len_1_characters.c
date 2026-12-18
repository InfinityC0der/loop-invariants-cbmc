// Case P2_6: remaining-count copy of len + 1 characters (off-by-one write)
// Pattern source: Juliet CWE-193 (CWE-121/122)
#define MAXLEN 32
unsigned nondet_uint(void);

int main(void) {
  char src[MAXLEN + 1];
  char dst[MAXLEN + 1];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= MAXLEN);

  unsigned k = 0;
  unsigned rem = len + 1;

  while (rem > 0)
    __INVARIANT__
  {
    dst[k] = src[k];
    k++;
    rem--;
  }
  return 0;
}
