// Case 9: push items into a ring buffer (index wraparound)
#define CAP 16
#define N 64
unsigned nondet_uint(void);

int main(void) {
  int ring[CAP];
  int data[N];
  unsigned head = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(head < CAP);
  __CPROVER_assume(n <= N);

  unsigned i;
  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    ring[head] = data[i];
    head = (head + 1) % CAP;
  }
  return 0;
}
