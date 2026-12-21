# AiohttpCodeCert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="AiohttpCodeCert — Pure-Init Lean 4.37.0 Verification of aiohttp v3.14.5" src="assets/hero-light.svg" width="900">
</picture>

[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.25501956-3085FF)](https://doi.org/10.5281/zenodo.25501956)
[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D9488)](comparator.json)
[![CVEs 12/12](https://img.shields.io/badge/CVE--Reintro-12%2F12%20Caught-16A34A)](artifacts/rc_cve_reintro_receipt.json)
[![Python 3.14](https://img.shields.io/badge/CPython-3.14%20Pure--Py-7C3AED)](harness/test_parity.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B)](LICENSE)

<!-- fleet:constellation:start -->
Part of the [Jordan D. Endres](https://jordanendres.com) Formal Verification Constellation (`aiohttp-codecert`, `#67` async Python `T2` campaign adopting `ConstellationCore v1.1.0` `ByteSec`). See [llms.txt](llms.txt) for machine-readable summary and [AGENTS.md](AGENTS.md) for agent commands.
<!-- fleet:constellation:end -->

`AiohttpCodeCert` formally verifies **12 published 2025–2026 pure-Python security advisories (`H01`–`H12`)** in pinned **`aio-libs/aiohttp` tag `v3.14.5`** (`f17c631bddcfd4ec712342db28f1d3381a3fec71`, Apache-2.0) using **Pure-`Init` Lean 4.37.0** (zero Mathlib, axioms strictly `<= {propext}`, zero `Classical.choice`, zero `Quot.sound`, zero `sorryAx`) bound directly to live pure-Python `aiohttp v3.14.5` (`AIOHTTP_NO_EXTENSIONS=1`) via 100% offline CPython 3.14 execution.

## Certified Four-Pillar CVE Cohort (`12 / 12` `PASS_BUG_CAUGHT`)

| ID | Advisory | Pillar & Formal Safety Invariant | Disproof & Witness |
| :---: | :--- | :--- | :--- |
| `H01` | `CVE-2026-128132` | `WebSocketDataQueue` charges `128 B` `MSG_SIZE_OVERHEAD` per message and pauses reading | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H01/Disproof.lean) · `WITNESS_H01_*` |
| `H02` | `CVE-2026-54274` | `WebSocketReader` rejects oversized multi-chunk data frames at header parse before buffering | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H02/Disproof.lean) · `WITNESS_H02_*` |
| `H03` | `CVE-2026-59881` | Unnegotiated `RSV1=1` WS frames fail closed with `WSCloseCode.PROTOCOL_ERROR` | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H03/Disproof.lean) · `WITNESS_H03_*` |
| `H04` | `CVE-2026-128130` | `HttpParser.feed_data` clears `data = EMPTY` when parking remainder in `self._tail` | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H04/Disproof.lean) · `WITNESS_H04_*` |
| `H05` | `CVE-2026-128129` | Upgraded `RequestHandler` pauses transport reading once `_message_tail >= _read_bufsize` | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H05/Disproof.lean) · `WITNESS_H05_*` |
| `H06` | `CVE-2026-54273` | Pipelined HTTP/1 requests stop emitting and pause transport at `_max_msg_queue_size` | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H06/Disproof.lean) · `WITNESS_H06_*` |
| `H07` | `CVE-2025-69223` | `DeflateBuffer` bounds `ZLibDecompressor.decompress_sync` by `max_length` (`1.3.1.zlib-ng`) | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H07/Disproof.lean) · `WITNESS_H07_*` |
| `H08` | `CVE-2026-128127` | `BodyPartReader._align_base64_chunk` caps output to `size` and conserves `_b64_carry` | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H08/Disproof.lean) · `WITNESS_H08_*` |
| `H09` | `CVE-2026-54278` | `StreamReader._read_nowait(-1)` snapshots `count = len(_buffer)` against re-entrant refill | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H09/Disproof.lean) · `WITNESS_H09_*` |
| `H10` | `CVE-2026-34517` | `BaseRequest.post` checks cumulative `payload.total_bytes > client_max_size` (`+CVE-2025-69228`) | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H10/Disproof.lean) · `WITNESS_H10_*` |
| `H11` | `CVE-2025-69227` | Explicit `raise ValueError` security guards stay enforced under `python -O` (`__debug__=False`) | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H11/Disproof.lean) · `WITNESS_H11_*` |
| `H12` | `CVE-2026-34993` | `CookieJar.load` enforces pure-Python `_RestrictedCookieUnpickler` 7-class allowlist | [Disproof.lean](lean/AiohttpCodeCert/BugInjection/Historical/H12/Disproof.lean) · `WITNESS_H12_*` |

## Anti-Goodhart Dual TCB & Proof Receipts

- **Project-Owned 4-Strata TCB** (strictly excluding vendored canon): **Tier-1 `85 LOC` (`1.98% <= 5.0%`)** + Tier-2 Models `350 LOC` (`8.15%`) + Disjoint Lean Proofs `1,302 LOC` (`30.30%`) + Safe Host Python `2,560 LOC` (`59.58%`) = **`4,297 LOC`** (`100.00%`, exact `0`-LOC delta vs. `rc trust-audit boundary`).
- **Full 5-Strata Repo Sum**: `4,297` + `2,036` non-comment LOC (`2,466` raw lines) verbatim `lean/Vendor/ConstellationCoreSingle.lean` (`v1.1.0`, `1c7e19f886f8`, SHA-256 `b0d56d27...`) = **`6,333 LOC`** (`Tier-1 = 1.34%`).
- **Palomar 5-Kernel Replay**: `5/5` kernels (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) in `2.40 s`; `37` project-owned public Lean theorems (`51` incl. private; `25/25` Palomar axiom pins: `22` zero-axiom + `3` `[propext]`), `12/12` kernel-failing `lean/neg/neg_*.lean`.
- **Live Parity & Audit**: **`144 / 144`** Lean-emitted golden vectors (`artifacts/golden_vectors.json`, Pearson `r = 1.0`), **`12 / 12`** isolated `TempDir` reverse patches (`live_repo_unchanged = true`), `5/5` hard-negative self-tests, and `0` unpatched core defects (`artifacts/live_audit_report.json`).

## Reproducible Verification

```bash
# Run from the repository root (aiohttp-codecert/)
git clone --depth 1 --branch v3.14.5 https://github.com/aio-libs/aiohttp.git third_party/aiohttp
cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean && cd ..
AIOHTTP_NO_EXTENSIONS=1 uv run --no-project --python 3.14 --with pytest --with aiohappyeyeballs --with aiosignal --with attrs --with frozenlist --with multidict --with propcache --with yarl pytest tests/ harness/test_parity.py harness/test_witnesses.py -v -p no:cacheprovider
```

See [TRUSTED_BASE.md](docs/TRUSTED_BASE.md), [REPORT.md](docs/REPORT.md), and [SECURITY.md](SECURITY.md) for the Dual-TCB audit, modeling boundaries, and defensive disclosure policy.

## Attribution, AI Disclosure & Disclaimer

Authored by **Jordan D. Endres** (`Independent Researcher`, Madison, WI · ORCID [0009-0007-1081-324X](https://orcid.org/0009-0007-1081-324X) · [jordanendres.com](https://jordanendres.com), MIT License) with AI assistance from Antigravity (**Gemini 4 Neon (XHigh)**); all Lean 4.37.0 proofs, Palomar kernel replays, CPython 3.14 parity harnesses, and isolated CVE-reintroduction checks were independently machine-verified and human-reviewed.

> **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., the aio-libs / aiohttp project, or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
