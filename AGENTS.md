# AGENTS.md — AiohttpCodeCert

Repository-local verification contract for `aiohttp-codecert` (`aio-libs/aiohttp v3.14.5`, Pure-`Init` Lean `4.37.0`, CPython `3.14` pure-Python).

## Layout
- `lean/`: Pure-`Init` Lean `4.37.0` workspace (`lake_dir = "lean"`, zero repo-root `lean-toolchain`).
  - `lean/Vendor/ConstellationCoreSingle.lean`: Verbatim `v1.1.0` canon (`2,466` raw LOC / `2,036` code LOC, `ByteSec`, excluded from Tier-1 denominator).
  - `lean/AiohttpCodeCert/Spec/SecuritySpec.lean`: Tier-1 security spec (`85` LOC, `1.98% <= 5.0%`).
  - `lean/AiohttpCodeCert/{Spec,Proofs,BugInjection}/`: Tier-2 models, proofs (`<= {propext}`), and `12/12` historical disproofs.
  - `lean/neg/neg_*.lean`: `12` lowercase kernel-failing negative controls (`rc = 1`).
- `third_party/aiohttp/`: Gitignored read-only `aiohttp v3.14.5` (`f17c631bddcfd4ec712342db28f1d3381a3fec71`). Never edit in place.
- `harness/`, `patches/`, `scripts/`, `tests/`: Offline CPython `3.14` parity (`144` vectors), `12` surgical reverse diffs, Dual-TCB + `TempDir` CVE-reintro CLI, and archival `pytest`.

## Non-Negotiable Invariants
1. Keep `third_party/aiohttp/` read-only; run CVE-reintro strictly in `TemporaryDirectory()` with `AIOHTTP_NO_EXTENSIONS=1`.
2. Maintain `0 sorry`, `0 Classical.choice`, `0 Quot.sound`, `0 native_decide`, and Tier-1 `<= 5.0%` project-owned LOC (excluding `Vendor/`).
3. Keep `artifacts/codecert_bench_seeds.json` (`S1`-`S4`) disjoint from `artifacts/hf_bug_injection_export.json` (`H01`-`H12`).
4. Never commit `.venv/`, `uv.lock`, `.lake/`, or machine-local paths; enforce LF line endings.

## Verification Commands
```bash
cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean && cd ..
AIOHTTP_NO_EXTENSIONS=1 uv run --no-project --python 3.14 --with pytest --with aiohappyeyeballs --with aiosignal --with attrs --with frozenlist --with multidict --with propcache --with yarl pytest tests/ harness/test_parity.py harness/test_witnesses.py -v -p no:cacheprovider
```
