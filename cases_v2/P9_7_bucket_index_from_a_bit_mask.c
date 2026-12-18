// Case P9_7: bucket index from a bit mask (out-of-bounds index)
// Pattern source: Juliet CWE-129 (CWE-121/122)
#define N 64
#define BUCKETS 8
unsigned nondet_uint(void);

int main(void) {
  unsigned keys[N];
  unsigned cnt[BUCKETS];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  unsigned i;

  for (i = 0; i != n; i++)
    __INVARIANT__
  {
    cnt[keys[i] & (BUCKETS - 1)]++;
  }
  return 0;
}
