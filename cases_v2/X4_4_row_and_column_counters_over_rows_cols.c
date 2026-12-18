// Case X4_4: row and column counters over rows * COLS (flattened index overflow)
// Pattern source: SV-COMP-style
#define ROWS 6
#define COLS 10
unsigned nondet_uint(void);

int main(void) {
  short img[ROWS * COLS];
  unsigned rows = nondet_uint();
  __CPROVER_assume(rows <= ROWS);

  unsigned total = rows * COLS;
  unsigned r = 0;
  unsigned c = 0;
  unsigned k;

  for (k = 0; k < total; k++)
    __INVARIANT__
  {
    img[r * COLS + c] = 0;
    c++;
    if (c == COLS) {
      c = 0;
      r++;
    }
  }
  return 0;
}
