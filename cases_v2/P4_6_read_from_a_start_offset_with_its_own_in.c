// Case P4_6: read from a start offset with its own index (out-of-bounds read)
// Pattern source: Juliet CWE-126
#define IN_CAP 128
#define OUT_CAP 32
unsigned nondet_uint(void);

int main(void) {
  char in[IN_CAP];
  char out[OUT_CAP];
  unsigned start = nondet_uint();
  unsigned n = nondet_uint();
  __CPROVER_assume(start <= IN_CAP);
  __CPROVER_assume(n <= OUT_CAP);
  __CPROVER_assume(n <= IN_CAP - start);

  unsigned i;
  unsigned j = start;

  for (i = 0; i < n; i++)
    __INVARIANT__
  {
    out[i] = in[j];
    j++;
  }
  return 0;
}
