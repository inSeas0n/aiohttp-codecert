/-
  AiohttpCodeCert.Spec.SecuritySpec — Tier-1 Security Specification (<= 5.0% Project-Owned LOC)
  Concise, non-tautological behavioral security invariants for all 12 verified 2025-2026
  pure-Python aio-libs/aiohttp v3.14.5 CVEs (H1-H12) across 4 async HTTP/WebSocket pillars.
  Pure Init-only Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/

import Vendor.ConstellationCoreSingle
import AiohttpCodeCert.Spec.WebSocket
import AiohttpCodeCert.Spec.HttpParser
import AiohttpCodeCert.Spec.DecompBody
import AiohttpCodeCert.Spec.FormCookie

namespace AiohttpCodeCert.Spec.SecuritySpec

open ConstellationCore.Protocol
open AiohttpCodeCert.Spec.WebSocket
open AiohttpCodeCert.Spec.HttpParser
open AiohttpCodeCert.Spec.DecompBody
open AiohttpCodeCert.Spec.FormCookie

/-- H1 (CVE-2026-128132): Every reachable `WebSocketDataQueue` state charges
    `payloadBytes + msgCount * 128` and pauses reading whenever `chargedBytes > queueLimit`. -/
def H01_WsQueueOverheadPause : Prop :=
  ∀ (limit : Nat) (st : WsQueueState),
    Reachable (h1WsQueueTransSys limit) st →
    st.chargedBytes = st.payloadBytes + st.msgCount * WS_MSG_SIZE_OVERHEAD ∧
    (st.queueLimit < st.chargedBytes → st.readingPaused = true)

/-- H2 (CVE-2026-54274): Oversized WebSocket data frames (`partialLen + declaredLen >= maxMsgSize`)
    are rejected at header parse (`rejectTooBig`) before buffering a single payload byte. -/
def H02_WsHeaderOversizeRejected : Prop :=
  ∀ (op : WsOpcode) (maxMsgSize partialLen declaredLen chunkLen : Nat),
    isDataOpcode op = true →
    0 < maxMsgSize →
    maxMsgSize ≤ partialLen + declaredLen →
    wsCheckHeaderBeforeBuffer op maxMsgSize partialLen declaredLen chunkLen = .rejectTooBig ∧
    wsHeaderBufferedBytes (wsCheckHeaderBeforeBuffer op maxMsgSize partialLen declaredLen chunkLen) = 0

/-- H3 (CVE-2026-59881): Without negotiated `permessage-deflate` (`negotiatedCompress = false`),
    any WebSocket frame with `RSV1 = true` fails closed with `WSCloseCode.PROTOCOL_ERROR`. -/
def H03_WsUnnegotiatedRsv1Rejected : Prop :=
  ∀ (rsv2 rsv3 : Bool),
    wsValidateRsvBits false true rsv2 rsv3 = .protocolError

/-- H4 (CVE-2026-128130): `HttpParser.feed_data` maintains disjoint remainder ownership—whenever
    `parserTailLen > 0`, `returnedTailLen = 0` so bytes cannot be duplicated or replayed. -/
def H04_HttpTailNoDuplicateReplay : Prop :=
  ∀ (bufLen consumed : Nat) (queueFull upgraded : Bool),
    let res := parserPauseRemainder bufLen consumed queueFull upgraded
    (0 < res.parserTailLen → res.returnedTailLen = 0) ∧
    res.parserTailLen + res.returnedTailLen ≤ bufLen

/-- H5 (CVE-2026-128129): Every reachable upgraded `RequestHandler` state pauses transport
    reading whenever `tailLen > 0` and `readBufsize <= tailLen`. -/
def H05_UpgradedTailPausesAtBufsize : Prop :=
  ∀ (readBufsize : Nat) (st : UpgradedTailState),
    Reachable (h5UpgradedTailTransSys readBufsize) st →
    0 < st.tailLen →
    st.readBufsize ≤ st.tailLen →
    st.bufferPaused = true

/-- H6 (CVE-2026-54273): Every reachable pipelined HTTP/1 connection bounds `inFlight <= maxQueueSize`
    and pauses reading once `inFlight >= maxQueueSize` (for `maxQueueSize > 0`). -/
def H06_PipelineQueueBoundedAndPaused : Prop :=
  ∀ (maxQueueSize : Nat) (st : PipelineQueueState),
    0 < maxQueueSize →
    Reachable (h6PipelineTransSys maxQueueSize) st →
    st.inFlight ≤ maxQueueSize ∧
    (maxQueueSize ≤ st.inFlight → st.bufferPaused = true)

/-- H7 (CVE-2025-69223): `DeflateBuffer.feed_data` bounds every single `decompress_sync` call
    to at most `max(maxDecompressSize, lowWater)` bytes and flags remaining compressed data. -/
def H07_DeflateMaxLengthBounded : Prop :=
  ∀ (maxDecomp lowWater avail : Nat),
    let (emitted, more) := deflateFeedStep maxDecomp lowWater avail
    emitted ≤ deflateEffectiveMaxLen maxDecomp lowWater ∧
    (deflateEffectiveMaxLen maxDecomp lowWater < avail → more = true)

/-- H8 (CVE-2026-128127): Non-EOF `BodyPartReader._align_base64_chunk` strictly bounds returned
    chunk length to `size` and preserves every byte across `(outChunk, carry)`. -/
def H08_MultipartBase64ChunkCapped : Prop :=
  ∀ (chunk : List Nat) (size : Nat),
    (alignBase64Chunk chunk size false).outChunk.length ≤ size ∧
    (alignBase64Chunk chunk size false).outChunk.length +
      (alignBase64Chunk chunk size false).carry.length = chunk.length

/-- H9 (CVE-2026-54278): `StreamReader._read_nowait(-1)` drains strictly the `initialChunks`
    present at entry, leaving re-entrantly refilled chunks buffered instead of overflowing. -/
def H09_StreamReadNowaitReentrantBounded : Prop :=
  ∀ (initialChunks refillChunks : Nat),
    (streamReadNowaitDrain initialChunks refillChunks).1 = initialChunks ∧
    (0 < initialChunks → (streamReadNowaitDrain initialChunks refillChunks).2 = refillChunks)

/-- H10 (CVE-2026-34517 + CVE-2025-69228): `BaseRequest.post` rejects any multipart form whose
    cumulative byte total across all fields exceeds `maxSize > 0`, and accepted forms obey `total <= maxSize`. -/
def H10_MultipartPostCumulativeMaxSize : Prop :=
  ∀ (maxSize : Nat) (fields : List (List Nat)),
    0 < maxSize →
    (maxSize < sumNats fields.flatten → checkMultipartPostSize maxSize fields = .entityTooLarge maxSize) ∧
    (multipartPostAccepted (checkMultipartPostSize maxSize fields) = true →
      multipartPostTotal (checkMultipartPostSize maxSize fields) ≤ maxSize)

/-- H11 (CVE-2025-69227): Explicit `ValueError` checks on malformed EOF CRLF, missing field
    name, and EOF read count remain identically enforced under `python -O` (`debugMode = false`). -/
def H11_SecurityChecksEnforcedUnderPyO : Prop :=
  (∀ (dbg : Bool) (bs : List Nat), isExactCrLf bs = false → checkMultipartEofCrlf dbg bs = .valueError) ∧
  (∀ (dbg : Bool), checkMultipartFieldName dbg false = .valueError) ∧
  (∀ (dbg : Bool) (n : Nat), 2 < n → checkMultipartEofCount dbg n = .valueError)

/-- H12 (CVE-2026-34993): `_RestrictedCookieUnpickler` accepts a legacy pickle stream only when
    every referenced global belongs strictly to `_ALLOWED_CLASSES` (rejecting all RCE gadgets). -/
def H12_CookieJarRestrictedUnpickler : Prop :=
  ∀ (globals : List PickleGlobal),
    restrictedUnpicklerAccepts globals = true →
    ∀ g, g ∈ globals → isAllowedCookiePickleGlobal g = true

/-- Master conjunction of all 12 verified pure-Python `aio-libs/aiohttp v3.14.5` security invariants. -/
def AllAiohttpSecurityInvariants : Prop :=
  H01_WsQueueOverheadPause ∧
  H02_WsHeaderOversizeRejected ∧
  H03_WsUnnegotiatedRsv1Rejected ∧
  H04_HttpTailNoDuplicateReplay ∧
  H05_UpgradedTailPausesAtBufsize ∧
  H06_PipelineQueueBoundedAndPaused ∧
  H07_DeflateMaxLengthBounded ∧
  H08_MultipartBase64ChunkCapped ∧
  H09_StreamReadNowaitReentrantBounded ∧
  H10_MultipartPostCumulativeMaxSize ∧
  H11_SecurityChecksEnforcedUnderPyO ∧
  H12_CookieJarRestrictedUnpickler

end AiohttpCodeCert.Spec.SecuritySpec
