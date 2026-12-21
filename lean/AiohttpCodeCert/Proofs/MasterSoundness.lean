/-
  AiohttpCodeCert.Proofs.MasterSoundness — Master Conjunction Theorem for aiohttp v3.14.5
  Pure Init-only Lean 4.37.0 (zero Mathlib, axioms strictly <= {propext},
  zero Classical.choice, zero Quot.sound, zero sorryAx).
-/

import AiohttpCodeCert.Spec.SecuritySpec
import AiohttpCodeCert.Proofs.WebSocketProofs
import AiohttpCodeCert.Proofs.HttpParserProofs
import AiohttpCodeCert.Proofs.DecompBodyProofs
import AiohttpCodeCert.Proofs.FormCookieProofs

namespace AiohttpCodeCert.Proofs.MasterSoundness

open AiohttpCodeCert.Spec.SecuritySpec
open AiohttpCodeCert.Proofs.WebSocketProofs
open AiohttpCodeCert.Proofs.HttpParserProofs
open AiohttpCodeCert.Proofs.DecompBodyProofs
open AiohttpCodeCert.Proofs.FormCookieProofs

/-- Master theorem certifying all 12 pure-Python security invariants (H1-H12) of
    `aio-libs/aiohttp v3.14.5` (`f17c631bddcfd4ec712342db28f1d3381a3fec71`). -/
theorem all_aiohttp_security_invariants_sound : AllAiohttpSecurityInvariants :=
  ⟨h01_ws_queue_overhead_pause,
   h02_ws_header_oversize_rejected,
   h03_ws_unnegotiated_rsv1_rejected,
   h04_http_tail_no_duplicate_replay,
   h05_upgraded_tail_pauses_at_bufsize,
   h06_pipeline_queue_bounded_and_paused,
   h07_deflate_max_length_bounded,
   h08_multipart_base64_chunk_capped,
   h09_stream_read_nowait_reentrant_bounded,
   h10_multipart_post_cumulative_max_size,
   h11_security_checks_enforced_under_py_o,
   h12_cookiejar_restricted_unpickler⟩

end AiohttpCodeCert.Proofs.MasterSoundness
