// Case X4_1: walk one column of a row-major matrix (flattened index overflow)
// Pattern source: SV-COMP-style
#define ROWS 8
#define COLS 8
unsigned nondet_uint(void);

int main(void) {
  int m[ROWS * COLS];
  unsigned rows = nondet_uint();
  unsigned col = nondet_uint();
  __CPROVER_assume(rows <= ROWS);
  __CPROVER_assume(col < COLS);

  unsigned r;

  for (r = 0; r != rows; r++)
    __INVARIANT__
  {
    m[r * COLS + col] = 0;
  }
  return 0;
}
