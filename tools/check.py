"""Local pre-check with gcc + AddressSanitizer (not CBMC): exec runs, ref induction, trivial invariant.
Usage: python3 tools/check.py [CASE_ID ...]"""
import sys, os, subprocess, json, re
sys.path.insert(0, os.path.dirname(__file__))
from specs import S
from render import cbmc, test
W = os.path.join(os.path.dirname(os.path.abspath(__file__)), "work"); os.makedirs(W, exist_ok=True)
only = sys.argv[1:] 
env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=0", UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=0")
def build(c, mode):
    src = os.path.join(W, f"{c['id']}_{mode}.c"); exe = src[:-2]
    open(src, "w").write(test(c, mode))
    r = subprocess.run(["gcc", "-O0", "-g", "-w", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", src, "-o", exe], capture_output=True, text=True)
    return exe if r.returncode == 0 else ("COMPILE: " + r.stderr[-600:])
def run(exe, lo, hi):
    r = subprocess.run([exe, str(lo), str(hi)], capture_output=True, text=True, env=env, timeout=300)
    return r.returncode, r.stdout.strip(), r.stderr
res = {}
for c in S:
    if only and c["id"] not in only: continue
    # also make sure the CBMC version compiles as plain C (with stub decls)
    cb = cbmc(c).replace("__INVARIANT__", "")
    stub = "#define __CPROVER_assume(x) ((void)0)\n#define __CPROVER_same_object(a,b) 1\n#define __CPROVER_POINTER_OFFSET(p) 0L\n"
    open(os.path.join(W, c["id"] + "_cbmc.c"), "w").write(stub + cb)
    r = subprocess.run(["gcc", "-fsyntax-only", "-Wall", "-Wno-unused-variable", "-Wno-unused-but-set-variable", os.path.join(W, c["id"] + "_cbmc.c")], capture_output=True, text=True)
    out = {"syntax": "ok" if r.returncode == 0 and not r.stderr.strip() else r.stderr.strip()[-300:]}
    for mode, n in (("exec", 4000), ("ind", 60000), ("triv", 20000)):
        exe = build(c, mode)
        if exe.startswith("COMPILE"): out[mode] = exe; continue
        rc, so, se = run(exe, 1, n + 1)
        m = re.search(r"runs=(\d+) iters=(\d+) hits=(\d+)", so)
        err = ""
        if rc != 0:
            mm = re.search(r"(ERROR: AddressSanitizer: [\w-]+|runtime error: .*|INVARIANT VIOLATED: .*|SEGV)", se)
            err = mm.group(1)[:160] if mm else se.strip()[-160:]
        out[mode] = dict(rc=rc, stats=m.groups() if m else None, err=err)
    res[c["id"]] = out
    ok_exec = out["exec"] if isinstance(out["exec"], str) else (out["exec"]["rc"] == 0)
    ok_ind = (not isinstance(out["ind"], str)) and out["ind"]["rc"] == 0
    ok_triv = (not isinstance(out["triv"], str)) and out["triv"]["rc"] != 0
    flag = "OK " if (ok_exec is True and ok_ind and ok_triv and out["syntax"] == "ok") else "BAD"
    e, i, t = out["exec"], out["ind"], out["triv"]
    fmt = lambda x: x if isinstance(x, str) else (f"rc={x['rc']} {x['stats']} {x['err']}")
    print(f"{flag} {c['id']:5} syntax={out['syntax'][:80]} | exec {fmt(e)} | ind {fmt(i)} | triv {fmt(t)}", flush=True)
json.dump(res, open(os.path.join(W, "results.json"), "w"), indent=1)
