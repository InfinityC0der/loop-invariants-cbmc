// Case 3: pointer walk to an end pointer (pointer past end)
#define N 64
unsigned nondet_uint(void);

int main(void) {
  char buf[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  char *p = buf;
  char *end = buf + n;
  while (p < end)
    __INVARIANT__
  {
    *p = 0;
    p++;
  }
  return 0;
}
