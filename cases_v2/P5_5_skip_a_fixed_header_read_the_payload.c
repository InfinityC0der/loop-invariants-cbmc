// Case P5_5: skip a fixed header, read the payload (out-of-bounds read)
// Pattern source: Juliet CWE-127
#define PKT_CAP 128
#define HDR 8
unsigned nondet_uint(void);

int main(void) {
  unsigned char pkt[PKT_CAP];
  unsigned char body[PKT_CAP];
  unsigned plen = nondet_uint();
  __CPROVER_assume(plen <= PKT_CAP - HDR);

  const unsigned char *p = pkt + HDR;
  unsigned i;

  for (i = 0; i != plen; i++)
    __INVARIANT__
  {
    body[i] = p[i];
  }
  return 0;
}
