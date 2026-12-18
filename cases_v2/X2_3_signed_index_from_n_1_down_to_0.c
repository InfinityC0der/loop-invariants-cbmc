// Case X2_3: signed index from n - 1 down to 0 (out-of-bounds write)
// Pattern source: SV-COMP-style
#define N 64
unsigned nondet_uint(void);
int nondet_int(void);

int main(void) {
  int a[N];
  int n = nondet_int();
  __CPROVER_assume(n >= 0 && n <= N);

  int i;

  for (i = n - 1; i >= 0; i--)
    __INVARIANT__
  {
    a[i] = 0;
  }
  return 0;
}
