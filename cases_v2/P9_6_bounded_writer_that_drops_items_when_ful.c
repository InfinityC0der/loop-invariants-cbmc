// Case P9_6: bounded writer that drops items when full (out-of-bounds index)
// Pattern source: Juliet CWE-129 (CWE-121/122)
#define N 64
#define CAP 16
unsigned nondet_uint(void);

int main(void) {
  int in[N];
  int out[CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  unsigned w = 0;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    if (in[i] > 0 && w < CAP) {
      out[w] = in[i];
      w++;
    }
  }
  return 0;
}
