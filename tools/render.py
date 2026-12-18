import re, textwrap
def ind(s, n):
    return "\n".join((" " * n + l) if l.strip() else "" for l in s.split("\n"))
def uses_int(c): return "nondet_int()" in c["pre"] + c["init"]
def header(c):
    lines = [f"// Case {c['id']}: {c['title']} ({c['risk']})", f"// Pattern source: {c['src']}"]
    for h in c["incl"]: lines.append(f"#include <{h}>")
    for k, v in c["defs"].items(): lines.append(f"#define {k} {v}")
    lines.append("unsigned nondet_uint(void);")
    if uses_int(c): lines.append("int nondet_int(void);")
    out = "\n".join(lines) + "\n"
    if c["top"]: out += "\n" + c["top"]
    return out
def loop_head(c):
    L = c["loop"]
    return f"for ({L[1]}; {L[2]}; {L[3]})" if L[0] == "for" else f"while ({L[1]})"
def cbmc(c):
    body = ind(c["body"], 4)
    s = header(c) + "\nint main(void) {\n" + ind(c["pre"], 2) + "\n"
    if c["init"]: s += ind(c["init"], 2) + "\n"
    s += "\n  " + loop_head(c) + "\n    __INVARIANT__\n  {\n" + body + "\n  }\n"
    if c["post"]: s += ind(c["post"], 2) + "\n"
    s += "  return 0;\n}\n"
    return re.sub(r"\n{3,}", "\n\n", s)

PRELUDE = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <limits.h>
static unsigned long long __st;
static unsigned __rnd(void){ __st = __st*6364136223846793005ULL + 1442695040888963407ULL; return (unsigned)(__st >> 33); }
static unsigned __ru(void){ unsigned r=__rnd(), s=r%12;
  if(s<3) return __rnd()%(2*BIGV+2); if(s<6) return __rnd()%18; if(s==6) return UINT_MAX-__rnd()%4;
  if(s==7) return __rnd()*2u+__rnd(); return __rnd()%(BIGV+2); }
static int __ri(void){ unsigned s=__rnd()%10; if(s<4) return (int)(__rnd()%(2*BIGV+2))-4; if(s<6) return (int)(__rnd()%20)-10;
  if(s==6) return INT_MAX-(int)(__rnd()%4); if(s==7) return INT_MIN+(int)(__rnd()%4); return (int)(__rnd()*2u+__rnd()); }
unsigned nondet_uint(void){ return __ru(); }
int nondet_int(void){ return __ri(); }
#define __CPROVER_assume(c) do{ if(!(c)) return 0; }while(0)
/* object registry for same_object / POINTER_OFFSET */
static char *__ob[16]; static long __os[16]; static int __on;
static void __reg(void *p, long sz){ __ob[__on]=(char*)p; __os[__on]=sz; __on++; }
static int __obj(const void *p){ for(int k=0;k<__on;k++){ if((char*)p>=__ob[k] && (char*)p<=__ob[k]+__os[k]) return k; } return -1; }
#define __CPROVER_same_object(a,b) (__obj(a)>=0 && __obj(a)==__obj(b))
#define __CPROVER_POINTER_OFFSET(p) (__obj(p)>=0 ? (long)((char*)(p)-__ob[__obj(p)]) : -1L)
static void __fill(void *p, long n){ unsigned char *q=p; for(long k=0;k<n;k++){ unsigned r=__rnd(); q[k]=(r%7==0)?0:(r%5==0?' ':(unsigned char)(r>>8)); } }
static long __iters, __runs, __hits;
#define CHECK(c) do{ if(!(c)){ fprintf(stderr,"INVARIANT VIOLATED: %s (seed %llu)\n", #c, __seed0); abort(); } }while(0)
static unsigned long long __seed0;
'''
def bigv(c):
    vals = [v for v in c["defs"].values()]
    return max(vals) * 2 + 8
def regs(c):
    out = "__on = 0;\n"
    for name, size, fill in c["objs"]:
        out += f"__reg({name}, (long)({size}));\n"
        if fill: out += f"__fill({name}, (long)({size}));\n"
    return out
def havoc_code(c, trivial):
    out = ""
    for h in c["havoc"]:
        v, kind = h[0], h[1]
        if kind in ("u", "i"):
            hint = h[2]; gen = "__ru()" if kind == "u" else "__ri()"
            if hint:
                out += f"if (__rnd() % 2) {v} = (__typeof__({v}))(({hint}) + ((__rnd() % 5 == 0) ? (int)(__rnd() % 5) - 2 : 0)); else {v} = (__typeof__({v})){gen};\n"
            else:
                out += f"{v} = (__typeof__({v})){gen};\n"
        else:
            _, _, base, maxb, hint = h
            rand = f"(__typeof__({v}))((char*)({base}) + ((__rnd() % 6 == 0) ? (long)__ri() : (long)(__rnd() % ((maxb)+24)) - 12))".replace("(maxb)", f"({maxb})")
            if hint:
                out += f"if (__rnd() % 2) {v} = (__typeof__({v}))({hint}); else {v} = {rand};\n"
            else:
                out += f"{v} = {rand};\n"
    return out
def test(c, mode):
    """mode: exec | ind | triv"""
    s = "#define BIGV %d\n" % bigv(c) + PRELUDE + "\n"
    hdr = header(c).replace("unsigned nondet_uint(void);\n", "").replace("int nondet_int(void);\n", "")
    s += hdr + "\nstatic int case_main(void) {\n" + ind(c["pre"], 2) + "\n" + ind(regs(c), 2) + "\n"
    if c["init"]: s += ind(c["init"], 2) + "\n"
    L = c["loop"]
    cond = L[2] if L[0] == "for" else L[1]
    ref = "1" if mode == "triv" else c["ref"]
    if mode == "exec":
        s += "  __runs++;\n  " + loop_head(c) + "\n  {\n    CHECK(" + ref + ");\n    __iters++;\n" + ind(c["body"], 4) + "\n  }\n  CHECK(" + ref + ");\n"
        if c["post"]: s += ind(c["post"], 2) + "\n"
    else:
        if L[0] == "for": s += f"  {L[1]};\n"
        s += ind(havoc_code(c, mode == "triv"), 2) + "\n"
        s += f"  if (!(({ref}) && ({cond}))) return 0;\n  __hits++;\n"
        s += "  int __brk = 1;\n  do {\n" + ind(c["body"], 4) + "\n    __brk = 0;\n  } while (0);\n  if (__brk) return 0;\n"
        if L[0] == "for": s += f"  {L[3]};\n"
        s += f"  CHECK({ref});\n"
    s += "  return 0;\n}\n"
    s += r'''
int main(int argc, char **argv) {
  unsigned long long lo = strtoull(argv[1], 0, 10), hi = strtoull(argv[2], 0, 10);
  for (unsigned long long sd = lo; sd < hi; sd++) { __seed0 = sd; __st = sd * 2654435761ULL + 7; __rnd(); case_main(); }
  printf("runs=%ld iters=%ld hits=%ld\n", __runs, __iters, __hits);
  return 0;
}
'''
    return s
