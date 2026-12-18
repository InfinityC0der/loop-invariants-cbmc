// Case X5_3: search from the end, reads a[i - 1] (unsigned underflow)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);
int nondet_int(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);
  int key = nondet_int();

  unsigned i = n;

  while (i > 0)
    __INVARIANT__
  {
    if (a[i - 1] == key)
      break;
    i--;
  }
  return 0;
}
