// Case P5_3: backward read between start and end (out-of-bounds read)
// Pattern source: Juliet CWE-127
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char buf[CAP];
  char out[CAP];
  unsigned start = nondet_uint();
  unsigned end = nondet_uint();
  __CPROVER_assume(end <= CAP);
  __CPROVER_assume(start <= end);

  unsigned r = end;

  while (r > start)
    __INVARIANT__
  {
    r--;
    out[r - start] = buf[r];
  }
  return 0;
}
