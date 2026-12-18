// Case P1_6: copy counted in bytes, indexed in elements (out-of-bounds write)
// Pattern source: Juliet CWE-805 (CWE-121/122)
#define N 32
unsigned nondet_uint(void);

int main(void) {
  int dst[N];
  int src[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned bytes = n * sizeof(int);
  unsigned b;

  for (b = 0; b != bytes; b += sizeof(int))
    __INVARIANT__
  {
    dst[b / sizeof(int)] = src[b / sizeof(int)];
  }
  return 0;
}
