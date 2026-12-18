# Retrieval-Augmented Loop Invariant Generation for Spatial Memory Safety in C

Can a small open-weight LLM write loop invariants that the CBMC model checker accepts, and does showing it one closely matched, already-verified example help?

On a 105-loop benchmark, Qwen2.5-Coder-7B (4-bit, run on a DGX Spark node) produced a CBMC-accepted invariant in:

| Condition | Pass rate |
|---|---|
| No example | 51/525 = 9.7% |
| Generic example (templates T1–T5) | 95/525 = 18.1% |
| Matched example (most similar other verified loop) | 172/525 = 32.8% |

Every pass is a CBMC proof that the loop is memory-safe for all input sizes.

## How it works

1. The model sees a C loop with an `__INVARIANT__` slot (and, depending on the condition, one solved example) and answers inside `<inv>...</inv>` tags.
2. `run.py` inserts the answer as `__CPROVER_loop_invariant(...)`.
3. `goto-cc` → `goto-instrument --apply-loop-contracts` → `cbmc --bounds-check --pointer-check` decides PASS / FAIL / ERROR (NO_INVARIANT if no usable answer).

## Files

| Path | What it is |
|---|---|
| `run.py` | Pipeline: prompts the model, extracts the invariant, checks it with CBMC |
| `cases_v2/`, `cases_v2.json` | The 105-loop benchmark (15 patterns × 7), with reference invariants and generic templates |
| `cases_v2_nn.json`, `templates_v2.json` | Matched-example assignments and the matched examples themselves |
| `templates.json` | The 5 generic examples (T1–T5) |
| `results_v2_qwen7b.csv` | 105 × 5 runs, no-example (`none`) and generic (`example`) conditions |
| `results_v2nn_qwen7b_full.csv` | 105 × 5 runs, matched-example condition |
| `per_pattern.py`, `pattern_counts.tex` | Per-pattern pass rates (Figure 4 of the report) |
| `tools/` | Scripts that generate the benchmark loops and build the matched examples |
| `cases/`, `cases.json`, `results_qwen7b_5runs_nov16.csv`, `results_qwen30b.csv` | Earlier 10-loop pilot and its results |
| `RESULTS.md` | Headline numbers |

Patterns P1–P9 are bug types from NIST Juliet C/C++ 1.3 (CWE-805, 193, 806, 126, 127, 124, 131, 170, 129); X1–X6 are loop shapes from SV-COMP (strided, reverse, two indexes, 2D/flattened, early exit, pointer increment).

## Reproducing

Requires CBMC (with `goto-cc`, `goto-instrument`) on your PATH and an OpenAI-compatible model server such as llama.cpp's `llama-server` on `localhost:8080`.

```bash
# check every loop: reference invariant must PASS, trivial invariant 1 must FAIL
python3 run.py --cases-file cases_v2.json --check-refs

# no-example + generic-example conditions
python3 run.py --cases-file cases_v2.json --model-name qwen7b --out results_v2_qwen7b.csv

# matched-example condition
python3 run.py --cases-file cases_v2_nn.json --templates-file templates_v2.json \
    --model-name qwen7b --out results_v2nn_qwen7b_full.csv

# per-pattern breakdown
python3 per_pattern.py results_v2_qwen7b.csv results_v2nn_qwen7b_full.csv
```

## Notes

- Matched examples were chosen using the shape of the known answer, so 32.8% is a best case for retrieval; a real retriever must match on code alone.
- Only the 7B model has run on the full benchmark so far.
- An AI assistant (Claude, Anthropic) was used to help write the scripts in this repository (pipeline, benchmark generation and analysis). All results were produced by running them and checked with CBMC.

Ayush Singh · The Data Mine VIP, Purdue University · Fall 2026
