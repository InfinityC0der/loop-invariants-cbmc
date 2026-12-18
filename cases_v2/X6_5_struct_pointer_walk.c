// Case X6_5: struct pointer walk (pointer past end / misaligned)
// Pattern source: SV-COMP-style
#define N 32
unsigned nondet_uint(void);

struct item {
  int x;
  int y;
};

int main(void) {
  struct item items[N];
  unsigned n = nondet_uint();
  __CPROVER_assume(n <= N);

  struct item *it = items;

  while (it != items + n)
    __INVARIANT__
  {
    *it = (struct item){ 0, 1 };
    it++;
  }
  return 0;
}
