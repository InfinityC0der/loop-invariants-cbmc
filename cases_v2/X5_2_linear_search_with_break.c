// Case X5_2: linear search with break (read past buffer)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);
int nondet_int(void);

int main(void) {
  int a[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);
  int key = nondet_int();

  unsigned i = 0;

  while (i != n)
    __INVARIANT__
  {
    if (a[i] == key)
      break;
    i++;
  }
  return 0;
}
