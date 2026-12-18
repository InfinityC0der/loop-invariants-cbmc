// Case X6_3: pointer advanced while a counter runs down (pointer past end)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  unsigned char buf[CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= CAP);

  unsigned char *p = buf;
  unsigned left = n;

  while (left > 0)
    __INVARIANT__
  {
    *p = 0;
    p++;
    left--;
  }
  return 0;
}
