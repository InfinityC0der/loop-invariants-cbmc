// Case P9_3: signed index checked on both sides (out-of-bounds index)
// Pattern source: Juliet CWE-129 (CWE-121/122)
#define N 40
#define CAP 20
unsigned nondet_uint(void);

int main(void) {
  int keys[N];
  char seen[CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  int idx;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    idx = keys[i];
    if (idx >= 0 && idx < CAP)
      seen[idx] = 1;
  }
  return 0;
}
