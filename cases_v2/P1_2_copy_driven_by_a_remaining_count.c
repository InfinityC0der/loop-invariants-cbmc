// Case P1_2: copy driven by a remaining-count (out-of-bounds write)
// Pattern source: Juliet CWE-805 (CWE-121/122)
#define CAP 48
unsigned nondet_uint(void);

int main(void) {
  char dst[CAP];
  char src[CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= CAP);

  unsigned i = 0;
  unsigned rem = n;

  while (rem > 0)
    __INVARIANT__
  {
    dst[i] = src[i];
    i++;
    rem--;
  }
  return 0;
}
