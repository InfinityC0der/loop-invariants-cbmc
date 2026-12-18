// Case P1_7: struct array copy (out-of-bounds write)
// Pattern source: Juliet CWE-805 (CWE-121/122)
#define N 24
unsigned nondet_uint(void);

struct pair {
  int key;
  int val;
};

int main(void) {
  struct pair dst[N];
  struct pair src[N];
  unsigned cnt = nondet_uint();
  __CPROVER_assume(cnt <= N);

  unsigned j;

  for (j = 0; j != cnt; j++)
    __INVARIANT__
  {
    dst[j] = src[j];
  }
  return 0;
}
