// Case X5_1: sentinel search (key stored at a[n]) (read past buffer)
// Pattern source: SV-COMP-style
#define CAP 64
unsigned nondet_uint(void);
int nondet_int(void);

int main(void) {
  int a[CAP];
  unsigned n = nondet_uint();
  __CPROVER_assume(n < CAP);
  int key = nondet_int();
  a[n] = key;

  unsigned i = 0;

  while (a[i] != key)
    __INVARIANT__
  {
    i++;
  }
  return 0;
}
