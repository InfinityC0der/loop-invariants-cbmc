// Case 4: bounded string scan, strnlen-style (read past buffer)
#define N 64
unsigned nondet_uint(void);

int main(void) {
  char s[N];
  unsigned max = nondet_uint();
  __CPROVER_assume(max <= N);

  unsigned i = 0;
  while (i < max && s[i] != '\0')
    __INVARIANT__
  {
    i++;
  }
  return 0;
}
