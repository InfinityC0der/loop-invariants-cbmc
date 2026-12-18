// Case X3_5: partition into even and odd outputs (write index outruns buffer)
// Pattern source: SV-COMP-style
#define N 48
unsigned nondet_uint(void);

int main(void) {
  int in[N];
  int even[N];
  int odd[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;
  unsigned e = 0;
  unsigned o = 0;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    if (in[i] % 2 == 0) {
      even[e] = in[i];
      e++;
    } else {
      odd[o] = in[i];
      o++;
    }
  }
  return 0;
}
