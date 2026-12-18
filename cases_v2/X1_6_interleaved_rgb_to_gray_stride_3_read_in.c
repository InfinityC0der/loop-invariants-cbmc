// Case X1_6: interleaved RGB to gray (stride 3 read index) (stride index overflow)
// Pattern source: SV-COMP-style
#define PIX 32
unsigned nondet_uint(void);

int main(void) {
  unsigned char rgb[3 * PIX];
  unsigned char gray[PIX];
  unsigned npix = nondet_uint();
  __CPROVER_assume(npix <= PIX);

  unsigned p;
  unsigned o = 0;

  for (p = 0; p < npix; p++)
    __INVARIANT__
  {
    gray[p] = rgb[o];
    o += 3;
  }
  return 0;
}
