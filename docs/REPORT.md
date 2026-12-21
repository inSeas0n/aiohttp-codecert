# AiohttpCodeCert: Pure-Init Lean 4.37.0 Real-Code Formal Verification of `aio-libs/aiohttp v3.14.5` Async HTTP & WebSocket Invariants

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI · ORCID [0009-0007-1081-324X](https://orcid.org/0009-0007-1081-324X) · [jordanendres.com](https://jordanendres.com))
**Date:** 2026-12-21 · **Version:** 1.0.0 · **License:** MIT
**Upstream Target:** `aio-libs/aiohttp` tag `v3.14.5` (`f17c631bddcfd4ec712342db28f1d3381a3fec71`, Apache-2.0)

---

## 1. Executive Summary

`AiohttpCodeCert` (`#67`) formally verifies **12 published 2025–2026 pure-Python security advisories (`H01`–`H12`)** in pinned `aio-libs/aiohttp v3.14.5` across four orthogonal asynchronous HTTP and WebSocket security pillars grounded in WebSocket framing [1], permessage-deflate compression [2], HTTP Semantics [3], HTTP/1.1 transfer framing [4], `multipart/form-data` parsing [5], and DEFLATE stream compression [7]. It is the first Python verification campaign to adopt `ConstellationCore v1.1.0` (`ByteSec` Pillar 6 + `Protocol` Pillar 4) verbatim.

Every invariant is proved in **Pure-`Init` Lean 4.37.0** [6] without Mathlib (`0 sorry`, axioms strictly `<= {propext}`, `0 Classical.choice`, `0 Quot.sound`), independently replayed across **5 Palomar Lean kernels** (`KERNEL_PARANOID`, `2.40 s`), and bound directly to read-only `third_party/aiohttp` execution via **Dual-Layer Native Windows CPython 3.14 (`uv` / `pytest`, `AIOHTTP_NO_EXTENSIONS=1`, `0` Docker, `0` WSL2, `0 B` GPU)**:

- **Layer 1A (Live Black-Box Golden-Vector Parity):** `144 / 144` Lean-emitted accept and reject vectors (`artifacts/golden_vectors.json`, `12` per advisory `H01`–`H12`) executed offline against live `aiohttp v3.14.5` APIs with exact `100%` agreement (`Pearson r = 1.0`, `36/36` across all four pillars, zero U-curve divergence, live `1.3.1.zlib-ng` verified for `H07`, and clean child `python -O` subprocess verified for `H11`).
- **Layer 1B (Isolated `TemporaryDirectory()` CVE-Reintroduction):** `12 / 12` surgical reverse-patch `.diff` files verified `PASS_BUG_CAUGHT` (`WITNESS_H01_*`..`WITNESS_H12_*`) via both `scripts/trust_audit.py` and `rc trust-audit cve-reintro` with `live_repo_unchanged = true`, `12/12` clean baseline passes, `SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS` token scrubbing, and `5/5` hard-negative anti-mirage self-tests.
- **Anti-Goodhart Dual TCB:** Project-owned Tier-1 specification `85 / 4,297` LOC (`1.98% <= 5.0%`), strictly excluding the verbatim `2,036` code LOC (`2,466` raw lines) vendored canon (`lean/Vendor/ConstellationCoreSingle.lean`; `6,333` full 5-strata LOC), with exact `0`-LOC delta against `rc trust-audit boundary`.
- **Defensive Offline `v3.14.5` Audit & Downstream Exports:** Honoring upstream `THREAT_MODEL.md` and `SECURITY_EXTRA.md` guidance, the offline audit detects `0` unpatched core pure-Python defects (`artifacts/live_audit_report.json`: `status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"`, `auto_embargo_latched = false`), emitting `12` canonical Quad-HF `v1.4` rows (`artifacts/hf_bug_injection_export.json`, `language = "python"`, `domain = "python_async_http_ws"`) and `4` strictly disjoint Python Harbor `1.3` holdout seeds (`S1`–`S4` in `artifacts/codecert_bench_seeds.json`).

---

## 2. Four-Pillar Verification Architecture & Advisory Registry

### 2.1 Pillar I — WebSocket Framing, Queue Backpressure & Extension Gating (`H01`–`H03`)

WebSocket frame parsing [1] and `permessage-deflate` negotiation [2] expose high-fanout memory and state-desync surfaces:

- **`H01` (`CVE-2026-128132`, `GHSA-5rmc-48h2-hvcm`, commit `0ae507423f68`):** `WebSocketDataQueue.feed_data()` previously charged only `size` bytes, allowing bursts of empty or tiny WebSocket messages to queue indefinitely without triggering `pause_reading()`. `h01_ws_queue_overhead_pause` certifies via `ConstellationCore.Protocol.inv_holds_all_reachable` over `h1WsQueueTransSys` that every reachable queue state charges `payloadBytes + msgCount * 128` (`MSG_SIZE_OVERHEAD = 128`) and pauses reading once `chargedBytes > queueLimit`.
- **`H02` (`CVE-2026-54274`, `GHSA-xcgm-r5h9-7989`, commit `14b6ee851fb1`):** Incomplete multi-chunk WebSocket data frames previously bypassed `max_msg_size` enforcement until full assembly. `h02_ws_header_oversize_rejected` uses `ConstellationCore.ByteSec.sliceInBounds` to certify that any data frame with `maxMsgSize > 0` and `partialLen + declaredLen >= maxMsgSize` rejects immediately (`WSCloseCode.MESSAGE_TOO_BIG`) with `0` payload bytes buffered.
- **`H03` (`CVE-2026-59881`, `GHSA-mq44-7p77-q5h7`, commit `47fb6ae354d4`):** `ClientSession._ws_connect()` omitted `compress=bool(compress)` when instantiating `WebSocketReader`, whose constructor defaulted to `compress=True`, allowing peers to transmit compressed `RSV1=1` frames without negotiating RFC 7692 `permessage-deflate` [2]. `h03_ws_unnegotiated_rsv1_rejected` certifies that whenever `negotiatedCompress = false`, any `RSV1 = 1` frame fails closed with `WSCloseCode.PROTOCOL_ERROR` [1].

### 2.2 Pillar II — HTTP/1 Parser Tail Ownership & Pipelining Backpressure (`H04`–`H06`)

HTTP/1.1 persistent connections and pipelining [4] require strict separation of parser buffers and transport flow control:

- **`H04` (`CVE-2026-128130`, `GHSA-28qf-cpwq-vmc2`, commit `47babd8c23ca`):** When `HttpParser.feed_data()` paused on a full message queue, it parked trailing bytes in `self._tail` without clearing `data = EMPTY`, returning the same remainder bytes to `RequestHandler` for duplicate replay. `h04_http_tail_no_duplicate_replay` certifies disjoint remainder ownership via case-splitting on `ConstellationCore.ByteSec.sliceInBounds`: whenever `parserTailLen > 0`, `returnedTailLen = 0` and `parserTailLen + returnedTailLen <= bufLen`.
- **`H05` (`CVE-2026-128129`, `GHSA-pw86-h8fm-j323`, commit `3d850ee9b925`):** Upgraded connections in `RequestHandler.data_received()` appended incoming wire bytes to `self._message_tail` without pausing the transport. `h05_upgraded_tail_pauses_at_bufsize` certifies via `Reachable (h5UpgradedTailTransSys readBufsize)` that `_buffer_paused = true` holds whenever `0 < tailLen` and `readBufsize <= tailLen`, and `_resume_reading_if_drained()` preserves the hold until drained.
- **`H06` (`CVE-2026-54273`, `GHSA-4fvr-rgm6-gqmc`, commit `dfdfa9d5aad5`):** Unbounded pipelined HTTP/1 requests behind a slow handler accumulated indefinitely in `RequestHandler._messages`. `h06_pipeline_queue_bounded_and_paused` certifies via `Reachable (h6PipelineTransSys maxQueueSize)` that `_msg_in_flight <= _max_msg_queue_size` (default `32`) and transport reading pauses at the cap.

### 2.3 Pillar III — Bounded Decompression, Base64 Multipart & Stream Re-entrancy (`H07`–`H09`)

Streaming body decoders handling DEFLATE/GZIP [7] and multipart encodings [5] must enforce strict per-step allocation caps:

- **`H07` (`CVE-2025-69223`, `GHSA-6mq8-rvhq-8wgg`, commit `2b920c39002c`):** `DeflateBuffer.feed_data()` previously invoked `ZLibDecompressor.decompress_sync()` without `max_length`, enabling single-call decompression bombs under `auto_decompress=True` [7]. `h07_deflate_max_length_bounded` certifies every call emits at most `max(maxDecompressSize, lowWater)` bytes and reports `dataAvailable = true` when truncated, verified live on Windows CPython `3.14.10` (`1.3.1.zlib-ng`).
- **`H08` (`CVE-2026-128127`, `GHSA-24c4-3p7v-29cm`, commit `a555ab698e08`):** Legacy base64 multipart lookahead in `BodyPartReader.read_chunk()` looped unboundedly past `size` across non-base64 whitespace runs. `h08_multipart_base64_chunk_capped` certifies that non-EOF `_align_base64_chunk` bounds returned bytes strictly to `<= size` while conserving exact byte length across `(outChunk, _b64_carry)`.
- **`H09` (`CVE-2026-54278`, `GHSA-g3cq-j2xw-wf74`, commit `4f7480e474cc`):** Draining unread buffers via `StreamReader._read_nowait(-1)` looped `while self._buffer:`, allowing re-entrant `resume_reading()` refills to bypass `client_max_size`. `h09_stream_read_nowait_reentrant_bounded` certifies that snapshotting `count = len(self._buffer)` drains strictly the `initialChunks` present at entry and leaves re-entrant refills buffered.

### 2.4 Pillar IV — Multipart Post Size, `-O` Asserts & Restricted CookieJar Unpickling (`H10`–`H12`)

Server form parsing [3, 5] and client session persistence enforce authorization and integrity boundaries:

- **`H10` (`CVE-2026-34517` + `CVE-2025-69228`, `GHSA-3wq7-rqq7-wx6j`, commits `cbb774f38330` + `b7dbd35375ae`):** `BaseRequest.post()` previously checked non-file multipart fields only after full buffering and reset byte counts per field. `h10_multipart_post_cumulative_max_size` certifies that cumulative `payload.total_bytes > client_max_size` rejects overflowing single- or multi-field forms with `HTTPRequestEntityTooLarge` and bounds every accepted form to `<= maxSize`.
- **`H11` (`CVE-2025-69227`, `GHSA-jj3x-wxrx-4x23`, commit `bc1319ec3cbf`):** Security checks on malformed multipart EOF CRLF (`multipart.py`), repeated EOF reads, and missing field names (`web_request.py`) previously used `assert`, which Python strips under `python -O` (`__debug__ == False`). `h11_security_checks_enforced_under_py_o` certifies explicit `ValueError` enforcement independent of `debugMode`, verified live in a clean child `python -O` subprocess (`scripts/run_h11_py_o_child.py`).
- **`H12` (`CVE-2026-34993`, `GHSA-jg22-mg44-37j8`, commit `dcf40f30637e`):** `CookieJar.load()` previously called unrestricted `pickle.load()` on legacy cookie files. `h12_cookiejar_restricted_unpickler` certifies that pure-Python `_RestrictedCookieUnpickler.find_class()` accepts a legacy pickle stream only when every referenced global belongs strictly to the 7-entry `_ALLOWED_CLASSES` allowlist (`SimpleCookie`, `Morsel`, `defaultdict`, `tuple`, `set`, `frozenset`, `dict`).

---

## 3. Empirical Parity, CVE-Reintroduction & Palomar Results

| Verification Gate | Outcome | Quantitative Receipt |
| :--- | :---: | :--- |
| Lean 4.37.0 `lake build` (`-DwarningAsError=true -Dwarn.sorry=true`) | PASS | `115/115` jobs, `0` warnings, `0 sorry` |
| Axiom Audit (`lean/VerifyAxioms.lean` & `lean/Challenge.lean`) | PASS | `25/25` pins (`22` zero-axiom `[]` + `3` `[propext]`, `0 Classical.choice`, `0 Quot.sound`) |
| Palomar 5-Kernel Replay (`agy-verify --paranoid --palomar-ready`) | PASS | `5/5` kernels (`2.40 s`), `palomar_ready: true`, `25` theorems checked |
| Kernel-Failing Negative Controls (`lean/neg/neg_*.lean`) | PASS | `12/12` rejected (`rc = 1`, genuine `decide` falsification) |
| Layer 1A Live Golden-Vector Parity (`harness/test_parity.py`) | PASS | `144/144` exact matches (`36/36` per pillar), `Pearson r = 1.0`, `1.3.1.zlib-ng` + `python -O` |
| Layer 1B Isolated `TempDir` CVE-Reintro (`rc trust-audit cve-reintro`) | PASS | `12/12` `PASS_BUG_CAUGHT`, `live_repo_unchanged = true`, `12/12` clean baseline |
| Hard-Negative Anti-Mirage Self-Tests (`scripts/trust_audit.py self-test`) | PASS | `5/5` passed (`FAIL_SILENT_PASS_MIRAGE`, corrupt patch, `anti_goodhart_vendor_excluded`, syntax mirage, string-literal `sorry`) |
| Anti-Goodhart Dual TCB (`scripts/trust_audit.py` + `rc boundary`) | PASS | Tier-1 `85 / 4,297` (`1.98% <= 5.0%`), exact `0`-LOC delta vs. `rc`, `6,333` full 5-strata |
| Defensive Offline `v3.14.5` Audit (`scripts/audit_live_aiohttp.py`) | PASS | `CLEAR_PUBLIC_PATCHED_UPSTREAM`, `0` unpatched defects, `auto_embargo_latched = false` |
| Static Hygiene (`ruff check`, `ruff format --check`, `ty check`) | PASS | `0` errors, `0` warnings, `0` ignore comments |

---

## 4. Disclosure & Non-Affiliation

Authored by **Jordan D. Endres** (Independent Researcher, Madison, WI; MIT License) with AI assistance from Antigravity (**Gemini 4 Neon (XHigh)**). All formal proofs, multi-kernel replays, offline Python parity checks, and isolated CVE-reintroduction receipts were independently machine-verified and human-reviewed.

> **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., the aio-libs / aiohttp project, or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.

---

## References

1. Fette, I., & Melnikov, A. (2011). *The WebSocket Protocol*. RFC 6455, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC6455>
2. Yoshino, T. (2015). *Compression Extensions for WebSocket*. RFC 7692, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC7692>
3. Fielding, R., Nottingham, M., & Reschke, J. (2022). *HTTP Semantics*. RFC 9110, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC9110>
4. Fielding, R., Nottingham, M., & Reschke, J. (2022). *HTTP/1.1*. RFC 9112, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC9112>
5. Masinter, L. (2015). *Returning Values from Forms: multipart/form-data*. RFC 7578, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC7578>
6. de Moura, L., & Ullrich, S. (2021). The Lean 4 Theorem Prover and Programming Language. In *Automated Deduction – CADE 28* (LNCS 12699, pp. 625–635). Springer. <https://doi.org/10.1007/978-3-030-79876-5_37>
7. Deutsch, P. (1996). *DEFLATE Compressed Data Format Specification version 1.3*. RFC 1951, Internet Engineering Task Force (IETF). <https://doi.org/10.17487/RFC1951>
