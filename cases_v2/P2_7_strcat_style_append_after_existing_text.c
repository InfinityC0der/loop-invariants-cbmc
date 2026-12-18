// Case P2_7: strcat-style append after existing text (off-by-one write)
// Pattern source: Juliet CWE-193 (CWE-121/122)
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char dst[CAP];
  char src[CAP];
  unsigned dlen = nondet_uint();
  unsigned slen = nondet_uint();
  __CPROVER_assume(dlen < CAP);
  __CPROVER_assume(slen < CAP);
  __CPROVER_assume(dlen + slen < CAP);
  src[slen] = '\0';

  unsigned i = 0;
  unsigned j = dlen;

  while (src[i] != '\0')
    __INVARIANT__
  {
    dst[j] = src[i];
    i++;
    j++;
  }
  dst[j] = '\0';
  return 0;
}
