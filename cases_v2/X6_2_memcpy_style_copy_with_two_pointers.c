// Case X6_2: memcpy-style copy with two pointers (pointer past end)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char dst[CAP];
  char src[CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= CAP);

  char *d = dst;
  const char *s = src;

  while (s != src + n)
    __INVARIANT__
  {
    *d = *s;
    d++;
    s++;
  }
  return 0;
}
