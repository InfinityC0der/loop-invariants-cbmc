# tools/

- specs.py    the 105 cases (15 patterns x 7), written as specs: code pieces, reference invariant, test hints
- render.py   turns a spec into the CBMC case file (cases_v2/*.c) and into local test programs
- check.py    local pre-check with gcc + AddressSanitizer (not a proof; run --check-refs with CBMC for that)
- build_nn.py builds the matched examples: templates_v2.json + cases_v2_nn.json

Run from the repo root:  python3 tools/build_nn.py
