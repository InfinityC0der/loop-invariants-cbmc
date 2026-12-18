// Case P8_7: scan for a newline placed at line[len] (read past buffer)
// Pattern source: Juliet CWE-170 (CWE-126)
#define CAP 128
unsigned nondet_uint(void);

int main(void) {
  unsigned char line[CAP];
  unsigned len = nondet_uint();
  __CPROVER_assume(len < CAP);
  line[len] = '\n';

  unsigned k = 0;

  while (line[k] != '\n')
    __INVARIANT__
  {
    k++;
  }
  return 0;
}
