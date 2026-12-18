// Case P6_5: fill backward from an end index (out-of-bounds write (below 0))
// Pattern source: Juliet CWE-124
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  int buf[CAP];
  int src[CAP];
  unsigned end = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(end <= CAP);
  __CPROVER_assume(n <= end);

  unsigned i;
  unsigned w = end;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    w--;
    buf[w] = src[i];
  }
  return 0;
}
