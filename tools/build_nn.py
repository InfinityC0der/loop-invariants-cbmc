"""Builds templates_v2.json + cases_v2_nn.json: for each case, pick the most similar OTHER case
(same answer shape first, same type preferred) and use its code + CBMC-verified answer as the example.
Run from the repo root:  python3 tools/build_nn.py"""
import sys, json, re, collections
import os
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from specs import S
from render import cbmc
WHY = {
'P1': "The loop test (i != n, or a count that runs down) does not bound the index by itself, so state the bound: the counter stays between 0 and n, and n still holds after the last step (use <=, not <). If a second variable is used as an index or counts down, state the exact equation linking it to the counter.",
'P2': "The copy includes the terminator, so the counter runs one past the string length. Bound it by len + 1 (or by len when the loop stops at the terminator placed at src[len]). If a second index moves with it, state that equation too.",
'P3': "The source length was clamped to m before the loop, so m is the real bound: the counter stays <= m. If another variable indexes the destination or counts down, link it to the counter with an equation.",
'P4': "The loop bound comes from the destination length, and the source was assumed at least that long. Bound the counter by that length (<=, so it still holds after the last step); if a read index moves separately, state how it relates to the counter. For a test like i + 1 < n, bound i itself: i <= n.",
'P5': "Reads go through an offset that was checked before the loop (off + n <= CAP). The invariant only needs to bound the counter (<= n); if the read index is its own variable, state it as off + counter. For a lower bound (i - lag, or a countdown), keep the index above that bound too.",
'P6': "Writes go through an offset that was checked before the loop. Bound the counter (<= n); if the write index is its own variable, state it exactly (off + i, or end - i when it moves down). For i - lag or a range [lo, hi), keep the counter inside both ends.",
'P7': "The heap buffer was allocated for exactly n elements, so the counter must stay <= n (one past the last slot after the final step). If a second index or a count-down is involved, state the equation linking it to the counter. For a sentinel slot at a[n], the scan stops there, so the bound is n.",
'P8': "The scan stops at a terminator that is guaranteed at a known position (s[len]) or at an explicit max. The index can never move past that position, so bound it by len or max, not by the loop test.",
'P9': "The index taken from the data is checked inside the loop, so it needs no invariant. What needs bounding is the loop counter, because the loop test uses != (or a count-down) and does not bound it: counter <= n.",
'X1': "The loop steps by more than 1, and its test (i + k <= n) is false at exit, so do not copy it. Bound the counter itself (i <= n). If a second index moves in lockstep, or the step must stay aligned, state that equation (j * S == i, i % 2 == 0).",
'X2': "The loop counts down, so the index starts at n and decreases. Bound it from above (i <= n; or i < n when it starts at n - 1). If a second index counts up at the same time, state that the two add up to n. For a pointer moving back, keep it in the same object with offset between 0 and n.",
'X3': "A second index moves at a different rate from the loop counter. State how the two relate (j <= i, k == i + j, k == 2 * i, i <= j + 1), then bound each one. Without that relation CBMC forgets the second index entirely.",
'X4': "The array is 2D stored flat, so the index is row * COLS + col or a running offset. Bound the row counter, and state the exact equation for any running index or row/column pair (r * COLS + c == k, d == i * (DIM + 1), row == m + r * COLS).",
'X5': "The loop can stop early (break, or a match), but the invariant must hold on every normal step. Bound the index by where the scan must stop: n for a counted search, or the position of the stored key or terminator.",
'X6': "A moving pointer must stay inside its object (__CPROVER_same_object) with its offset (__CPROVER_POINTER_OFFSET, in bytes) between 0 and the end. When elements are larger than 1 byte, also keep the offset a multiple of the element size. Use pointer equality, not < or >, and link any second pointer or counter to the first.",
}
def shape(ref):
    names = {}
    def sub(m):
        w = m.group(0)
        if w.startswith('__CPROVER') or w == 'sizeof' or w.isupper(): return w
        if w not in names: names[w] = f"v{len(names)}"
        return names[w]
    return re.sub(r'[A-Za-z_]\w*', sub, ref.replace(' ', ''))
def feats(ref):
    return (ref.count('&&'), '==' in ref, '%' in ref, '__CPROVER' in ref, '+' in ref or '-' in ref or '*' in ref)
def dist(a, b):
    fa, fb = feats(a), feats(b)
    return abs(fa[0]-fb[0]) + sum(2*(x != y) for x, y in zip(fa[1:], fb[1:]))
def question(c):
    code = cbmc(c).replace('__INVARIANT__', '/* LOOP INVARIANT HERE */')
    lines = code.split('\n')
    while lines and lines[0].startswith('//'): lines.pop(0)
    return '\n'.join(lines).strip()
fam = collections.defaultdict(list)
for c in S: fam[c['id'][:2]].append(c)
cases = json.load(open(os.path.join(ROOT, 'cases_v2.json')))
templates, picks = {}, {}
for c in S:
    sib = [d for d in fam[c['id'][:2]] if d['id'] != c['id']]
    k = int(c['id'][3:])
    order = lambda d: ((int(d['id'][3:]) - k) % 8)          # next sibling first (cyclic), spreads choices
    same = [d for d in sib if shape(d['ref']) == shape(c['ref'])]
    other = [d for d in S if d['id'][:2] != c['id'][:2] and shape(d['ref']) == shape(c['ref'])]
    if same: pool, how = same, 'same pattern, same answer shape'
    elif other: pool, how = other, 'other pattern, same answer shape'
    else: pool, how = sib, 'same pattern, different answer shape'
    best = sorted(pool, key=lambda d: (dist(d['ref'], c['ref']), d['tmpl'] != c['tmpl'], d['loop'][0] != c['loop'][0], order(d), d['id']))[0]
    picks[c['id']] = (best['id'], how)
    templates['NN_' + c['id']] = {"name": f"same-pattern example ({best['id']}) for {c['id']}",
                                   "question": question(best), "why": WHY[best['id'][:2]], "answer": best['ref']}
for e in cases: e['template'] = 'NN_' + e['id']; e['example_from'] = picks[e['id']][0]; e['example_match'] = picks[e['id']][1]
json.dump(templates, open(os.path.join(ROOT, 'templates_v2.json'), 'w'), indent=1)
with open(os.path.join(ROOT, 'cases_v2_nn.json'), 'w') as f:
    f.write("[\n" + ",\n".join("  " + json.dumps(o) for o in cases) + "\n]\n")
print(collections.Counter(v[1] for v in picks.values()))
print('different shape:', [(k, v[0]) for k, v in picks.items() if v[1].endswith('different answer shape')])
print('example usage counts:', collections.Counter(v[0] for v in picks.values()).most_common(5))
