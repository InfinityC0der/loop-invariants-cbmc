// Case 10: walk a linked list with a count limit (null dereference)
#include <stddef.h>
unsigned nondet_uint(void);

struct node {
  int val;
  struct node *next;
};

int main(void) {
  struct node n3 = {3, NULL};
  struct node n2 = {2, &n3};
  struct node n1 = {1, &n2};
  struct node n0 = {0, &n1};

  unsigned max = nondet_uint();
  __CPROVER_assume(max <= 10);

  struct node *p = &n0;
  unsigned cnt = 0;
  int sum = 0;
  while (p != NULL && cnt < max)
    __INVARIANT__
  {
    sum += p->val;
    p = p->next;
    cnt++;
  }
  return 0;
}
