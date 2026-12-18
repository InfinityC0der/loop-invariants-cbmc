// Case 8: walk a 2D tile stored in a flat buffer (flattened index overflow)
#define ROWS 8
#define COLS 8
unsigned nondet_uint(void);

int main(void) {
  int buf[ROWS * COLS];
  unsigned rows = nondet_uint();
  unsigned cols = nondet_uint();
  __CPROVER_assume(rows <= ROWS);
  __CPROVER_assume(cols >= 1 && cols <= COLS);

  unsigned total = rows * cols;
  unsigned r = 0, c = 0, k;
  for (k = 0; k < total; k++)
    __INVARIANT__
  {
    buf[r * COLS + c] = 0;
    c++;
    if (c == cols) {
      c = 0;
      r++;
    }
  }
  return 0;
}
