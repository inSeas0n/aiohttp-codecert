import AiohttpCodeCert

/-!
  Palomar Challenge File (`Challenge.lean`) for AiohttpCodeCert (`aio-libs/aiohttp v3.14.5`).
  Line 1 `import AiohttpCodeCert` is `exportMod` for `leanexport`.
  Restates all 12 headline security invariants + Master Soundness as anonymous `example`s
  and pins `#print axioms` 1:1 with `comparator.json["theorems"]` strictly `<= {propext}`
  (22 zero-axiom + 3 `[propext]`; zero `Classical.choice`, zero `Quot.sound`, zero `sorryAx`).
-/

example : AiohttpCodeCert.Spec.SecuritySpec.AllAiohttpSecurityInvariants :=
  AiohttpCodeCert.Proofs.MasterSoundness.all_aiohttp_security_invariants_sound

example : AiohttpCodeCert.Spec.SecuritySpec.H01_WsQueueOverheadPause :=
  AiohttpCodeCert.Proofs.WebSocketProofs.h01_ws_queue_overhead_pause

example : AiohttpCodeCert.Spec.SecuritySpec.H02_WsHeaderOversizeRejected :=
  AiohttpCodeCert.Proofs.WebSocketProofs.h02_ws_header_oversize_rejected

example : AiohttpCodeCert.Spec.SecuritySpec.H03_WsUnnegotiatedRsv1Rejected :=
  AiohttpCodeCert.Proofs.WebSocketProofs.h03_ws_unnegotiated_rsv1_rejected

example : AiohttpCodeCert.Spec.SecuritySpec.H04_HttpTailNoDuplicateReplay :=
  AiohttpCodeCert.Proofs.HttpParserProofs.h04_http_tail_no_duplicate_replay

example : AiohttpCodeCert.Spec.SecuritySpec.H05_UpgradedTailPausesAtBufsize :=
  AiohttpCodeCert.Proofs.HttpParserProofs.h05_upgraded_tail_pauses_at_bufsize

example : AiohttpCodeCert.Spec.SecuritySpec.H06_PipelineQueueBoundedAndPaused :=
  AiohttpCodeCert.Proofs.HttpParserProofs.h06_pipeline_queue_bounded_and_paused

example : AiohttpCodeCert.Spec.SecuritySpec.H07_DeflateMaxLengthBounded :=
  AiohttpCodeCert.Proofs.DecompBodyProofs.h07_deflate_max_length_bounded

example : AiohttpCodeCert.Spec.SecuritySpec.H08_MultipartBase64ChunkCapped :=
  AiohttpCodeCert.Proofs.DecompBodyProofs.h08_multipart_base64_chunk_capped

example : AiohttpCodeCert.Spec.SecuritySpec.H09_StreamReadNowaitReentrantBounded :=
  AiohttpCodeCert.Proofs.DecompBodyProofs.h09_stream_read_nowait_reentrant_bounded

example : AiohttpCodeCert.Spec.SecuritySpec.H10_MultipartPostCumulativeMaxSize :=
  AiohttpCodeCert.Proofs.FormCookieProofs.h10_multipart_post_cumulative_max_size

example : AiohttpCodeCert.Spec.SecuritySpec.H11_SecurityChecksEnforcedUnderPyO :=
  AiohttpCodeCert.Proofs.FormCookieProofs.h11_security_checks_enforced_under_py_o

example : AiohttpCodeCert.Spec.SecuritySpec.H12_CookieJarRestrictedUnpickler :=
  AiohttpCodeCert.Proofs.FormCookieProofs.h12_cookiejar_restricted_unpickler

/--
info: 'AiohttpCodeCert.Proofs.MasterSoundness.all_aiohttp_security_invariants_sound' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.MasterSoundness.all_aiohttp_security_invariants_sound

/--
info: 'AiohttpCodeCert.Proofs.WebSocketProofs.h01_ws_queue_overhead_pause' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.WebSocketProofs.h01_ws_queue_overhead_pause

/--
info: 'AiohttpCodeCert.Proofs.WebSocketProofs.h02_ws_header_oversize_rejected' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.WebSocketProofs.h02_ws_header_oversize_rejected

/--
info: 'AiohttpCodeCert.Proofs.WebSocketProofs.h03_ws_unnegotiated_rsv1_rejected' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.WebSocketProofs.h03_ws_unnegotiated_rsv1_rejected

/--
info: 'AiohttpCodeCert.Proofs.HttpParserProofs.h04_http_tail_no_duplicate_replay' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.HttpParserProofs.h04_http_tail_no_duplicate_replay

/--
info: 'AiohttpCodeCert.Proofs.HttpParserProofs.h05_upgraded_tail_pauses_at_bufsize' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.HttpParserProofs.h05_upgraded_tail_pauses_at_bufsize

/--
info: 'AiohttpCodeCert.Proofs.HttpParserProofs.h06_pipeline_queue_bounded_and_paused' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.HttpParserProofs.h06_pipeline_queue_bounded_and_paused

/--
info: 'AiohttpCodeCert.Proofs.DecompBodyProofs.h07_deflate_max_length_bounded' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.DecompBodyProofs.h07_deflate_max_length_bounded

/--
info: 'AiohttpCodeCert.Proofs.DecompBodyProofs.h08_multipart_base64_chunk_capped' depends on axioms: [propext]
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.DecompBodyProofs.h08_multipart_base64_chunk_capped

/--
info: 'AiohttpCodeCert.Proofs.DecompBodyProofs.h09_stream_read_nowait_reentrant_bounded' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.DecompBodyProofs.h09_stream_read_nowait_reentrant_bounded

/--
info: 'AiohttpCodeCert.Proofs.FormCookieProofs.h10_multipart_post_cumulative_max_size' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.FormCookieProofs.h10_multipart_post_cumulative_max_size

/--
info: 'AiohttpCodeCert.Proofs.FormCookieProofs.h11_security_checks_enforced_under_py_o' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.FormCookieProofs.h11_security_checks_enforced_under_py_o

/--
info: 'AiohttpCodeCert.Proofs.FormCookieProofs.h12_cookiejar_restricted_unpickler' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.Proofs.FormCookieProofs.h12_cookiejar_restricted_unpickler

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H01.h01_buggy_omits_ws_queue_overhead' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H01.h01_buggy_omits_ws_queue_overhead

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H02.h02_buggy_buffers_oversized_ws_header' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H02.h02_buggy_buffers_oversized_ws_header

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H03.h03_buggy_accepts_unnegotiated_rsv1' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H03.h03_buggy_accepts_unnegotiated_rsv1

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H04.h04_buggy_duplicates_parser_tail' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H04.h04_buggy_duplicates_parser_tail

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H05.h05_buggy_never_pauses_upgraded_tail' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H05.h05_buggy_never_pauses_upgraded_tail

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H06.h06_buggy_allows_unbounded_pipeline_queue' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H06.h06_buggy_allows_unbounded_pipeline_queue

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H07.h07_buggy_expands_deflate_unboundedly' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H07.h07_buggy_expands_deflate_unboundedly

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H08.h08_buggy_overreads_base64_multipart' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H08.h08_buggy_overreads_base64_multipart

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H09.h09_buggy_drains_reentrant_stream_refill' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H09.h09_buggy_drains_reentrant_stream_refill

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H10.h10_buggy_bypasses_cumulative_post_max_size' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H10.h10_buggy_bypasses_cumulative_post_max_size

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H11.h11_buggy_strips_asserts_under_py_o' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H11.h11_buggy_strips_asserts_under_py_o

/--
info: 'AiohttpCodeCert.BugInjection.Historical.H12.h12_buggy_unpickles_disallowed_global' does not depend on any axioms
-/
#guard_msgs (whitespace := lax) in
#print axioms AiohttpCodeCert.BugInjection.Historical.H12.h12_buggy_unpickles_disallowed_global
