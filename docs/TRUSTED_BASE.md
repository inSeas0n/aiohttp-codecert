# Trusted Computing Base (TCB) & Anti-Goodhart Dual Accounting

**Project:** `AiohttpCodeCert` (`v1.0.0`, MIT License)
**Target:** `aio-libs/aiohttp` tag `v3.14.5` (`f17c631bddcfd4ec712342db28f1d3381a3fec71`, `Apache-2.0`)
**Toolchain:** Pure-`Init` Lean `4.37.0` (`0` Mathlib, axioms `<= {propext}`) + Native Windows CPython `3.14.10` (`AIOHTTP_NO_EXTENSIONS=1`, `0` Docker, `0` WSL2, `0 B` GPU)

---

## 1. Anti-Goodhart Dual TCB Accounting (`0`-LOC Delta vs. `rc trust-audit boundary`)

To prevent denominator inflation from a vendored shared proof canon (`lean/Vendor/ConstellationCoreSingle.lean`, `2,466` raw lines / `2,036` non-comment code LOC), `AiohttpCodeCert` enforces the `Tier-1 <= 5.0%` gate strictly on the **4-Strata Project-Owned Denominator** (excluding `lean/Vendor/`), enforced programmatically by the `anti_goodhart_vendor_excluded` negative unit test inside `scripts/trust_audit.py self-test`, and transparently reports the full **5-Strata Repo Sum** alongside it.

### 1.1 Project-Owned 4-Strata Partition (`4,297 LOC`, Vendor Excluded)

| Stratum | Scope | Code LOC | Share of 4-Strata | Gate |
| :--- | :--- | ---: | ---: | :---: |
| **Stratum 1: Tier-1 Security Spec** | `lean/AiohttpCodeCert/Spec/SecuritySpec.lean` | `85` | **`1.98%`** | `PASS (<= 5.00%)` |
| **Stratum 2: Tier-2 Executable Models** | `lean/AiohttpCodeCert/Spec/{WebSocket,HttpParser,DecompBody,FormCookie}.lean` | `350` | `8.15%` | Verified Lean |
| **Stratum 3: Disjoint Lean Proofs** | `Proofs/*.lean`, `BugInjection/**/*.lean`, `AiohttpCodeCert.lean`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean` | `1,302` | `30.30%` | Verified Lean |
| **Stratum 4: Safe Host Python 3.14** | `harness/*.py`, `scripts/*.py`, `tests/*.py` (`0` ctypes/cffi) | `2,560` | `59.58%` | Safe Host |
| **Project-Owned 4-Strata Total** | `59` project-owned source files (`51` `.lean` + `8` `.py`) | **`4,297`** | **`100.00%`** | **`PASS_TRUST_BOUNDARY`** |

### 1.2 Full 5-Strata Repo Sum & Exact `rc trust-audit boundary` Reconciliation (`6,333 LOC`)

| Stratum / Counter | `scripts/trust_audit.py` | `rc trust-audit boundary` | Delta |
| :--- | ---: | ---: | ---: |
| Project-Owned Lean (`Strata 1 + 2 + 3`) | `1,737` | — | — |
| **Stratum 5: Vendored Canon** (`lean/Vendor/ConstellationCoreSingle.lean`, `v1.1.0`, SHA-256 `b0d56d27...`) | `2,036` (`2,466` raw lines) | — | — |
| Total Machine-Verified Lean (`52` positive `.lean` files) | `3,773` | `3,773` | **`0`** |
| Total Safe Host Python (`8` `.py` files) | `2,560` | `2,560` | **`0`** |
| **Full 5-Strata Total (`60` scanned files)** | **`6,333`** | **`6,333`** | **`0`** |
| Unverified Boundary LOC (`beta_audit`) | `0` (`0.00%`) | `0` (`0.00%`) | **`0`** |
| Tier-1 Ratio over Full 5-Strata (Informational Only) | `1.34%` | — | — |

### 1.3 Per-Module Tier-2 Executable Model & Safe Host Python Breakdown

Populated directly from `artifacts/trust_boundary_report.json["per_file"]`:

| File | Stratum | Code LOC |
| :--- | :--- | ---: |
| `lean/AiohttpCodeCert/Spec/SecuritySpec.lean` | Stratum 1 (Tier-1 Security Spec) | `85` |
| `lean/AiohttpCodeCert/Spec/WebSocket.lean` | Stratum 2 (Tier-2 Model — Pillar I) | `100` |
| `lean/AiohttpCodeCert/Spec/HttpParser.lean` | Stratum 2 (Tier-2 Model — Pillar II) | `83` |
| `lean/AiohttpCodeCert/Spec/DecompBody.lean` | Stratum 2 (Tier-2 Model — Pillar III) | `61` |
| `lean/AiohttpCodeCert/Spec/FormCookie.lean` | Stratum 2 (Tier-2 Model — Pillar IV) | `106` |
| `lean/Vendor/ConstellationCoreSingle.lean` | Stratum 5 (Vendored Canon `v1.1.0`, `ByteSec` + `Protocol`) | `2,036` |
| `harness/test_parity.py` | Stratum 4 (Safe Host Python — 144 Golden Vectors) | `717` |
| `harness/test_witnesses.py` | Stratum 4 (Safe Host Python — 12 CVE Witnesses) | `472` |
| `scripts/trust_audit.py` | Stratum 4 (Safe Host Python — Boundary/Reintro/Self-Test) | `601` |
| `tests/test_aiohttp_codecert.py` | Stratum 4 (Safe Host Python — Archival Gate Suite) | `291` |
| `scripts/audit_live_aiohttp.py` | Stratum 4 (Safe Host Python — Offline Defensive Audit) | `240` |
| `scripts/run_h11_py_o_child.py` | Stratum 4 (Safe Host Python — `python -O` Child Runner) | `158` |
| `scripts/run_py_witness.py` | Stratum 4 (Safe Host Python — Witness Runner + Scrubber) | `81` |
| `harness/__init__.py` | Stratum 4 (Safe Host Python — Package Marker) | `0` |

---

## 2. Axiom Footprint & Multi-Kernel Replay

- **Zero Mathlib, Zero `sorryAx`, Zero `native_decide`, Zero `Classical.choice`, Zero `Quot.sound`:** Every theorem pinned in `lean/Challenge.lean`, `lean/VerifyAxioms.lean`, and `comparator.json` (`25 / 25` theorems: `1` master conjunction + `12` pillar soundness theorems + `12` historical disproofs) sits strictly inside `<= {propext}` (`22` zero-axiom `[]` + `3` `[propext]` only: `all_aiohttp_security_invariants_sound`, `h07_deflate_max_length_bounded`, and `h08_multipart_base64_chunk_capped`).
- **Palomar 5-Kernel Replay:** Independently verified across `5/5` kernels (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) in `2.40 s` (`KERNEL_PARANOID`, `palomar_ready: true`). `lean4lean` is explicitly recorded as skipped due to `.olean` v4.37.0 header format incompatibility.
- **Negative Controls:** All `12` lowercase kernel-failing controls under `lean/neg/neg_01_*.lean`..`neg_12_*.lean` fail kernel checking (`rc = 1`) via ground `by decide` falsification of the buggy pre-fix models.

---

## 3. Modeling Boundaries & Explicit Assumptions

1. **Pure-Python Runtime Scope (`AIOHTTP_NO_EXTENSIONS=1`):** This campaign verifies the canonical pure-Python `aiohttp v3.14.5` implementation (`reader_py.py`, `http_parser.py`, `web_protocol.py`, `base_protocol.py`, `compression_utils.py`, `multipart.py`, `streams.py`, `web_request.py`, `cookiejar.py`, `client.py`, `client_ws.py`, `web_ws.py`, `http_exceptions.py`). Cython-only (`reader_c.pxd` `Py_ssize_t` wrap `CVE-2026-128128`) and C `llhttp` (`CVE-2026-69244`, `CVE-2026-54277`) advisories are explicitly out of scope so every claimed invariant is 100% live-reproducible without silent-pass mirages.
2. **Abstraction Bridge (Lean Tier-2 Models vs. Live CPython 3.14):** Lean theorems prove universal properties over the finite-state and ASCII `List Nat` Tier-2 models (`Spec/*.lean`). Specifically, `H09` (`streamReadNowaitDrain`) abstracts `StreamReader._read_nowait(-1)` as a closed-form snapshot `(initialChunks, refillChunks)` rather than an iterative pop loop, and `H10` (`checkMultipartPostSize`) sums decoded field payload bytes while live `BaseRequest.post()` checks wire `payload.total_bytes >= payload` (making rejection strictly conservative). Fidelity to live CPython 3.14 `aio-libs/aiohttp v3.14.5` across all 12 advisories is empirically locked via Layer 1A (`144/144` golden vectors, `Pearson r = 1.0`, `>= 0.85` floor + per-pillar U-curve divergence abort, including live black-box follow-up probes on `H07` `1.3.1.zlib-ng` and `python -O` child subprocess verification on `H11`) and Layer 1B (`12/12` isolated `TemporaryDirectory()` reverse patches, `5/5` hard-negative anti-mirage self-tests, and `SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS` token scrubbing).
3. **Sub-Cohort Support (`n < 5` Epistemic Null Floor):** Each of the four security pillars contains `n = 3` advisories (`< 5`), while the full campaign cohort contains `n = 12` advisories and `144` golden vectors (`36` per pillar). Per-pillar advisory catch rates are therefore suppressed to `null` for display inference (preventing small-sample over-interpretation), while raw counts (`3/3` per pillar, `12/12` aggregate) and `36/36` per-pillar golden-vector totals are preserved verbatim in unbiased aggregates.
4. **Underlying Runtime TCB:** Trust remains anchored in CPython `3.14.10`, `zlib` (`1.3.1.zlib-ng` on Windows), pure-Python `aiohttp` runtime dependencies (`multidict`, `yarl`, `attrs`, `frozenlist`, `propcache`, `aiosignal`, `aiohappyeyeballs`), and the Lean `4.37.0` / Palomar kernels.
5. **Threat-Model Boundary (`THREAT_MODEL.md`):** Items designated **User:** in upstream `THREAT_MODEL.md` (application-layer header sanitization on reflection, handler-side `await write()` backpressure, custom middleware error formatting) remain application responsibilities and are not claimed as library guarantees.
