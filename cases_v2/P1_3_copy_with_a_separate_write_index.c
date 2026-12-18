// Case P1_3: copy with a separate write index (out-of-bounds write)
// Pattern source: Juliet CWE-805 (CWE-121/122)
#define N 32
unsigned nondet_uint(void);

int main(void) {
  long dst[N];
  long src[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned r;
  unsigned w = 0;

  for (r = 0; r < n; r++)
    __INVARIANT__
  {
    dst[w] = src[r];
    w++;
  }
  return 0;
}
