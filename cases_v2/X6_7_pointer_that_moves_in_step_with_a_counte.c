// Case X6_7: pointer that moves in step with a counter (pointer past end)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char buf[CAP];
  unsigned off = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(off <= CAP);
  __CPROVER_assume(n <= CAP - off);

  char *p = buf + off;
  unsigned i;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    *p = 'a';
    p++;
  }
  return 0;
}
