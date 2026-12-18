// Case X3_7: palindrome check with lo/hi indexes (index crosses past end)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char s[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len >= 1 && len <= CAP);

  unsigned lo = 0;
  unsigned hi = len - 1;
  int ok = 1;

  while (lo < hi)
    __INVARIANT__
  {
    if (s[lo] != s[hi])
      ok = 0;
    lo++;
    hi--;
  }
  return 0;
}
