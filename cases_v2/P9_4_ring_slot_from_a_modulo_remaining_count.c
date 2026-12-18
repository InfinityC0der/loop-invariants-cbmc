// Case P9_4: ring slot from a modulo, remaining-count loop (out-of-bounds index)
// Pattern source: Juliet CWE-129 (CWE-121/122)
#define SLOTS 8
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int ring[SLOTS];
  int data[N];
  unsigned base = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i = 0;
  unsigned left = n;

  while (left > 0)
    __INVARIANT__
  {
    ring[(base + i) % SLOTS] = data[i];
    i++;
    left--;
  }
  return 0;
}
