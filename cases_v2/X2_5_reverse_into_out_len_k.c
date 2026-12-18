// Case X2_5: reverse into out[len - k] (unsigned underflow)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);

int main(void) {
  char in[CAP];
  char out[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= CAP);

  unsigned k = len;

  while (k > 0)
    __INVARIANT__
  {
    out[len - k] = in[k - 1];
    k--;
  }
  return 0;
}
