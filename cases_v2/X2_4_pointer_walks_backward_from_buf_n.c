// Case X2_4: pointer walks backward from buf + n (pointer before start)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char buf[CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= CAP);

  char *p = buf + n;

  while (p != buf)
    __INVARIANT__
  {
    p--;
    *p = 0;
  }
  return 0;
}
