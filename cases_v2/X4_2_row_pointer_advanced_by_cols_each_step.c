// Case X4_2: row pointer advanced by COLS each step (flattened index overflow)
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

  int *row = m;
  unsigned r;

  for (r = 0; r < rows; r++)
    __INVARIANT__
  {
    row[col] = 1;
    row += COLS;
  }
  return 0;
}
