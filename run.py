#!/usr/bin/env python3
"""
Does a retrieved example help an LLM write loop invariants that CBMC can verify?

For each C case, ask the model for a loop invariant under two conditions:
  none     - just the code
  example  - one solved example of a similar loop pattern first (simulates perfect retrieval)
Each answer is inserted into the code and checked with CBMC loop contracts.

Usage:
  python run.py --check-refs
  python run.py --model-name qwen7b
  python run.py --model-name qwen7b --runs 3 --cases c01,c06
  python run.py --cases-file cases_v2.json --check-refs
  python run.py --cases-file cases_v2.json --model-name qwen7b
  python run.py --cases-file cases_v2_nn.json --templates-file templates_v2.json \
      --model-name qwen7b --out results_v2nn_qwen7b_full.csv   # matched examples
"""
import argparse
import csv
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
TIMEOUT_S = 180

BASE_PROMPT = """You are helping a C verification tool (CBMC) prove memory safety.

Below is a C program. The loop marked with /* LOOP INVARIANT HERE */ needs a loop invariant.
The invariant must hold before the loop starts and after every iteration, and it must be strong
enough for CBMC to prove there are no out-of-bounds array accesses and no invalid pointer
dereferences inside the loop.

Rules:
- Answer with ONE C boolean expression over variables and constants that are in scope.
- Use C syntax only (&&, ||, <=, ==). No quantifiers, no function calls you made up.
- Do not rewrite the program. Briefly explain, then put the expression inside <inv></inv> tags.

Program:
```c
{code}
```"""


# ---------------------------------------------------------------- verification

def run(cmd, cwd):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT_S)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT"


def verify(code_template, invariant):
    """Return (status, detail). status is PASS, FAIL, or ERROR."""
    src = code_template.replace("__INVARIANT__", f"__CPROVER_loop_invariant({invariant})")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "t.c"), "w") as f:
            f.write(src)

        rc, out = run(["goto-cc", "t.c", "-o", "a.goto"], d)
        if rc != 0:
            return "ERROR", "compile: " + last_lines(out)

        rc, out = run(["goto-instrument", "--apply-loop-contracts", "a.goto", "b.goto"], d)
        if rc != 0:
            rc2, out2 = run(["goto-instrument", "--dfcc", "main", "--apply-loop-contracts",
                             "a.goto", "b.goto"], d)
            if rc2 != 0:
                return "ERROR", "instrument: " + last_lines(out + "\n" + out2)

        rc, out = run(["cbmc", "b.goto", "--bounds-check", "--pointer-check"], d)
        if os.environ.get("DEBUG_CBMC"):
            print("=" * 60, "\n" + src + "\n" + "-" * 60 + "\n" + out)
        if out == "TIMEOUT":
            return "ERROR", "cbmc timeout"
        if "VERIFICATION SUCCESSFUL" in out:
            return "PASS", ""
        if "VERIFICATION FAILED" in out:
            failed = [l.strip() for l in out.splitlines() if l.strip().endswith("FAILURE")]
            return "FAIL", " | ".join(failed[:3])
        return "ERROR", "cbmc: " + last_lines(out)


def last_lines(text, n=4):
    lines = [l for l in text.strip().splitlines() if l.strip()]
    return " / ".join(lines[-n:])[:400]


# ---------------------------------------------------------------- model

def ask_model(server, messages, temperature, max_tokens):
    body = json.dumps({
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }).encode()
    req = urllib.request.Request(server.rstrip("/") + "/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=600) as r:
        data = json.load(r)
    latency = time.time() - t0
    text = data["choices"][0]["message"]["content"]
    tokens = data.get("usage", {}).get("completion_tokens", "")
    return text, latency, tokens


def extract_invariant(text):
    m = re.findall(r"<inv>(.*?)</inv>", text, re.S)
    if m:
        inv = m[-1]
    else:
        m = re.findall(r"__CPROVER_loop_invariant\((.*)\)", text)
        if not m:
            return None
        inv = m[-1]
    inv = inv.strip().strip("`").strip().rstrip(";").strip()
    inner = re.match(r"^__CPROVER_loop_invariant\((.*)\)$", inv, re.S)
    if inner:
        inv = inner.group(1)
    inv = " ".join(inv.split()).rstrip(";").strip()
    if not inv or any(ch in inv for ch in "{};"):
        return None
    return inv


def build_messages(code_template, template=None):
    shown = code_template.replace("__INVARIANT__", "/* LOOP INVARIANT HERE */")
    msgs = []
    if template:
        msgs.append({"role": "user", "content": BASE_PROMPT.format(code=template["question"])})
        msgs.append({"role": "assistant",
                     "content": template["why"] + "\n<inv>" + template["answer"] + "</inv>"})
    msgs.append({"role": "user", "content": BASE_PROMPT.format(code=shown)})
    return msgs


# ---------------------------------------------------------------- main

def load(cases_file="cases.json", templates_file="templates.json"):
    with open(os.path.join(HERE, cases_file)) as f:
        cases = json.load(f)
    with open(os.path.join(HERE, templates_file)) as f:
        templates = json.load(f)
    for c in cases:
        with open(os.path.join(HERE, c["file"])) as f:
            c["code"] = f.read()
    return cases, templates


def check_refs(cases):
    print(f"{'case':<5} {'reference':<10} {'trivial (1)':<12} ok?")
    all_ok = True
    for c in cases:
        ref, ref_detail = verify(c["code"], c["ref"])
        triv, _ = verify(c["code"], "1")
        ok = ref == "PASS" and triv == "FAIL"
        all_ok &= ok
        print(f"{c['id']:<5} {ref:<10} {triv:<12} {'yes' if ok else 'NO'}"
              + (f"   ({ref_detail})" if ref != "PASS" else ""))
    print("\nAll cases valid." if all_ok else
          "\nSome cases need fixing before the experiment.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://localhost:8080")
    ap.add_argument("--model-name", default="model")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--max-tokens", type=int, default=1500)
    ap.add_argument("--cases", default="", help="comma-separated ids, e.g. c01,c06")
    ap.add_argument("--check-refs", action="store_true")
    ap.add_argument("--cases-file", default="cases.json", help="e.g. cases_v2.json")
    ap.add_argument("--templates-file", default="templates.json",
                    help="templates_v2.json for the matched-example run")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    cases, templates = load(args.cases_file, args.templates_file)
    if args.cases:
        keep = set(args.cases.split(","))
        cases = [c for c in cases if c["id"] in keep]

    if args.check_refs:
        check_refs(cases)
        return

    out_path = args.out or os.path.join(HERE, f"results_{args.model_name}.csv")
    fields = ["model", "case", "difficulty", "condition", "run", "status", "invariant",
              "latency_s", "completion_tokens", "detail"]
    tally = defaultdict(lambda: [0, 0])

    with open(out_path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for c in cases:
            for cond in ("none", "example"):
                tmpl = templates[c["template"]] if cond == "example" else None
                messages = build_messages(c["code"], tmpl)
                for r in range(1, args.runs + 1):
                    try:
                        text, latency, tokens = ask_model(args.server, messages,
                                                          args.temperature, args.max_tokens)
                    except Exception as e:
                        print(f"Model request failed: {e}\nIs llama-server running at {args.server}?")
                        sys.exit(1)
                    inv = extract_invariant(text)
                    if inv is None:
                        status, detail = "NO_INVARIANT", text[-200:].replace("\n", " ")
                    else:
                        status, detail = verify(c["code"], inv)
                    tally[(c["id"], cond)][0] += status == "PASS"
                    tally[(c["id"], cond)][1] += 1
                    w.writerow({"model": args.model_name, "case": c["id"],
                                "difficulty": c["difficulty"], "condition": cond, "run": r,
                                "status": status, "invariant": inv or "",
                                "latency_s": round(latency, 1), "completion_tokens": tokens,
                                "detail": detail})
                    f.flush()
                    print(f"{c['id']} {cond:<8} run {r}: {status:<12} {inv or ''}")

    print(f"\nResults saved to {out_path}\n")
    print(f"{'case':<5} {'difficulty':<12} {'no example':>11} {'with example':>13}")
    tot = {"none": [0, 0], "example": [0, 0]}
    for c in cases:
        a = tally[(c["id"], "none")]
        b = tally[(c["id"], "example")]
        for k, v in (("none", a), ("example", b)):
            tot[k][0] += v[0]
            tot[k][1] += v[1]
        print(f"{c['id']:<5} {c['difficulty']:<12} {a[0]:>5}/{a[1]:<5} {b[0]:>6}/{b[1]:<6}")
    pct = lambda v: f"{100 * v[0] / v[1]:.0f}%" if v[1] else "-"
    print(f"{'TOTAL':<18} {pct(tot['none']):>11} {pct(tot['example']):>13}")


if __name__ == "__main__":
    main()