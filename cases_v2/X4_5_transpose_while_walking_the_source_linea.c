// Case X4_5: transpose while walking the source linearly (flattened index overflow)
// Pattern source: SV-COMP-style
#define R 4
#define C 6
unsigned nondet_uint(void);

int main(void) {
  int src[R * C];
  int dst[C * R];
  unsigned rows = nondet_uint();
  __CPROVER_assume(rows <= R);

  unsigned total = rows * C;
  unsigned r = 0;
  unsigned c = 0;
  unsigned k;

  for (k = 0; k < total; k++)
    __INVARIANT__
  {
    dst[c * R + r] = src[k];
    c++;
    if (c == C) {
      c = 0;
      r++;
    }
  }
  return 0;
}
