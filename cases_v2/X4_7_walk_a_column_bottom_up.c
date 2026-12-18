// Case X4_7: walk a column bottom-up (unsigned underflow)
// Pattern source: SV-COMP-style
#define ROWS 12
#define COLS 5
unsigned nondet_uint(void);

int main(void) {
  long m[ROWS * COLS];
  unsigned rows = nondet_uint();
  unsigned col = nondet_uint();
  __CPROVER_assume(rows <= ROWS);
  __CPROVER_assume(col < COLS);

  unsigned r = rows;

  while (r > 0)
    __INVARIANT__
  {
    r--;
    m[r * COLS + col] = 0;
  }
  return 0;
}
