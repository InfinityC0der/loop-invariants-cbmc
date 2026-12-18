// Case P4_2: read index separate from the write index (out-of-bounds read)
// Pattern source: Juliet CWE-126
#define IN_CAP 64
#define OUT_CAP 64
unsigned nondet_uint(void);

int main(void) {
  int in[IN_CAP];
  int out[OUT_CAP];
  unsigned have = nondet_uint();
  unsigned want = nondet_uint();
  __CPROVER_assume(have <= IN_CAP);
  __CPROVER_assume(want <= OUT_CAP);
  __CPROVER_assume(want <= have);

  unsigned k;
  unsigned r = 0;

  for (k = 0; k < want; k++)
    __INVARIANT__
  {
    out[k] = in[r];
    r++;
  }
  return 0;
}
