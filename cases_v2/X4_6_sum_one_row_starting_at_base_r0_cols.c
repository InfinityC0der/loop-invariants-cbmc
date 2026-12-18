// Case X4_6: sum one row starting at base = r0 * COLS (flattened index overflow)
// Pattern source: SV-COMP-style
#define ROWS 8
#define COLS 16
unsigned nondet_uint(void);

int main(void) {
  unsigned m[ROWS * COLS];
  unsigned r0 = nondet_uint();
  unsigned cols = nondet_uint();
  __CPROVER_assume(r0 < ROWS);
  __CPROVER_assume(cols <= COLS);

  unsigned base = r0 * COLS;
  unsigned long s = 0;
  unsigned c;

  for (c = 0; c != cols; c++)
    __INVARIANT__
  {
    s += m[base + c];
  }
  return 0;
}
