// Case P3_4: copy until terminator or destination full (out-of-bounds write)
// Pattern source: Juliet CWE-806 (CWE-121/122)
#define DST_CAP 24
#define SRC_CAP 64
unsigned nondet_uint(void);

int main(void) {
  char dst[DST_CAP];
  char src[SRC_CAP];

  unsigned i = 0;

  while (i != DST_CAP && src[i] != '\0')
    __INVARIANT__
  {
    dst[i] = src[i];
    i++;
  }
  return 0;
}
