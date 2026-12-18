// Case X5_4: key/value lookup that stops when found (read past buffer)
// Pattern source: SV-COMP-style
#define N 48
unsigned nondet_uint(void);

int main(void) {
  unsigned keys[N];
  int vals[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);
  unsigned want = nondet_uint();

  int found = 0;
  int val = 0;
  unsigned i;

  for (i = 0; i != n && !found; i++)
    __INVARIANT__
  {
    if (keys[i] == want) {
      found = 1;
      val = vals[i];
    }
  }
  return 0;
}
