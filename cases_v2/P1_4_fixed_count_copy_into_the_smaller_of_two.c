// Case P1_4: fixed-count copy into the smaller of two buffers (out-of-bounds write)
// Pattern source: Juliet CWE-805 (CWE-121/122)
#define DST_CAP 50
#define SRC_CAP 100
unsigned nondet_uint(void);

int main(void) {
  double out[DST_CAP];
  double in[SRC_CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= DST_CAP);

  unsigned k;

  for (k = 0; k != len; k++)
    __INVARIANT__
  {
    out[k] = in[k] * 2.0;
  }
  return 0;
}
