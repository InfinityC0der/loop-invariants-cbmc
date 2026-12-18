// Case P4_4: checksum over a length-limited buffer (out-of-bounds read)
// Pattern source: Juliet CWE-126
#define BUF_CAP 256
unsigned nondet_uint(void);

int main(void) {
  unsigned char buf[BUF_CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len <= BUF_CAP);

  unsigned sum = 0;
  unsigned i;

  for (i = 0; i != len; i++)
    __INVARIANT__
  {
    sum += buf[i];
  }
  return 0;
}
