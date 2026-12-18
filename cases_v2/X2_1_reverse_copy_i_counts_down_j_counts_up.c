// Case X2_1: reverse copy: i counts down, j counts up (unsigned underflow)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int src[N];
  int dst[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i = n;
  unsigned j = 0;

  while (i > 0)
    __INVARIANT__
  {
    i--;
    dst[j] = src[i];
    j++;
  }
  return 0;
}
