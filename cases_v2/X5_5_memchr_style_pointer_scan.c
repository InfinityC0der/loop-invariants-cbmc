// Case X5_5: memchr-style pointer scan (pointer past end)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char buf[CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= CAP);
  char c = 'x';

  const char *p = buf;
  const char *end = buf + n;

  while (p != end && *p != c)
    __INVARIANT__
  {
    p++;
  }
  return 0;
}
