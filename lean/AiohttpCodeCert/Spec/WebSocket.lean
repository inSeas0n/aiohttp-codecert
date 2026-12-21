/-
  AiohttpCodeCert.Spec.WebSocket — Pillar I: WebSocket Framing & Queue Models (H1-H3)
  Anchors in aio-libs/aiohttp v3.14.5 (f17c631bddcfd4ec712342db28f1d3381a3fec71):
    - H1 (CVE-2026-128132): aiohttp/_websocket/reader_py.py (MSG_SIZE_OVERHEAD=128, WebSocketDataQueue)
    - H2 (CVE-2026-54274):  aiohttp/_websocket/reader_py.py (WebSocketReader._feed_data header size check)
    - H3 (CVE-2026-59881):  aiohttp/_websocket/reader_py.py & aiohttp/client.py (compress=bool(compress), RSV1)
  Pure Init-only Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/

import Vendor.ConstellationCoreSingle

namespace AiohttpCodeCert.Spec.WebSocket

open ConstellationCore.Protocol
open ConstellationCore.ByteSec

/-! ### H1: WebSocketDataQueue Per-Message Overhead & Reading Pause (CVE-2026-128132) -/

/-- Exact `MSG_SIZE_OVERHEAD` constant from `aiohttp/_websocket/reader_py.py:L63`. -/
def WS_MSG_SIZE_OVERHEAD : Nat := 128

/-- Queue state mirroring `WebSocketDataQueue` (`_size`, `_limit = limit * 2`, `_reading_paused`). -/
structure WsQueueState where
  chargedBytes : Nat
  msgCount     : Nat
  payloadBytes : Nat
  queueLimit   : Nat
  readingPaused : Bool
  deriving DecidableEq, Repr

/-- Single `WebSocketDataQueue.feed_data(data, size)` step with `MSG_SIZE_OVERHEAD = 128`. -/
def wsQueueFeedStep (st : WsQueueState) (msgSize : Nat) : WsQueueState :=
  let nextCharged := st.chargedBytes + (msgSize + WS_MSG_SIZE_OVERHEAD)
  let nextPaused := st.readingPaused || decide (st.queueLimit < nextCharged)
  { chargedBytes  := nextCharged
    msgCount      := st.msgCount + 1
    payloadBytes  := st.payloadBytes + msgSize
    queueLimit    := st.queueLimit
    readingPaused := nextPaused }

/-- Feed a sequence of message sizes into `WebSocketDataQueue`. -/
def wsQueueFeedAll (limit : Nat) (sizes : List Nat) : WsQueueState :=
  let init : WsQueueState :=
    { chargedBytes := 0, msgCount := 0, payloadBytes := 0, queueLimit := limit * 2, readingPaused := false }
  sizes.foldl wsQueueFeedStep init

/-- Transition system for `H1` using `ConstellationCore.Protocol.TransSys`. -/
def h1WsQueueTransSys (limit : Nat) : TransSys WsQueueState where
  init s :=
    s.chargedBytes = 0 ∧ s.msgCount = 0 ∧ s.payloadBytes = 0 ∧
    s.queueLimit = limit * 2 ∧ s.readingPaused = false
  step s s' := ∃ msgSize : Nat, s' = wsQueueFeedStep s msgSize

/-- Buggy pre-CVE-2026-128132 step omitting `MSG_SIZE_OVERHEAD` (`self._size += size`). -/
def wsQueueFeedStepBuggy (st : WsQueueState) (msgSize : Nat) : WsQueueState :=
  let nextCharged := st.chargedBytes + msgSize
  let nextPaused := st.readingPaused || decide (st.queueLimit < nextCharged)
  { chargedBytes  := nextCharged
    msgCount      := st.msgCount + 1
    payloadBytes  := st.payloadBytes + msgSize
    queueLimit    := st.queueLimit
    readingPaused := nextPaused }

def wsQueueFeedAllBuggy (limit : Nat) (sizes : List Nat) : WsQueueState :=
  let init : WsQueueState :=
    { chargedBytes := 0, msgCount := 0, payloadBytes := 0, queueLimit := limit * 2, readingPaused := false }
  sizes.foldl wsQueueFeedStepBuggy init

/-! ### H2: WebSocketReader Header-Time Oversize Rejection Before Buffering (CVE-2026-54274) -/

inductive WsOpcode where
  | continuation
  | text
  | binary
  | close
  | ping
  | pong
  deriving DecidableEq, Repr

def isDataOpcode : WsOpcode → Bool
  | .continuation => true
  | .text         => true
  | .binary       => true
  | .close        => false
  | .ping         => false
  | .pong         => false

inductive WsHeaderVerdict where
  | acceptHeader (bufferedPayload : Nat)
  | rejectTooBig
  deriving DecidableEq, Repr

/-- Exact `WebSocketReader._feed_data` `READ_PAYLOAD_LENGTH` check (`reader_py.py:L524-L538`):
    rejects whenever `maxMsgSize > 0`, data opcode, and `declaredLen + partialLen >= maxMsgSize`
    (equivalently `¬ sliceInBounds (partialLen + 1) declaredLen maxMsgSize` when `maxMsgSize > 0`),
    BEFORE buffering any incomplete chunk bytes (`bufferedPayload = 0`). -/
def wsCheckHeaderBeforeBuffer (opcode : WsOpcode) (maxMsgSize partialLen declaredLen firstChunkLen : Nat) :
    WsHeaderVerdict :=
  if decide (0 < maxMsgSize) && isDataOpcode opcode then
    if sliceInBounds (partialLen + 1) declaredLen maxMsgSize then
      .acceptHeader (Nat.min firstChunkLen declaredLen)
    else
      .rejectTooBig
  else
    .acceptHeader (Nat.min firstChunkLen declaredLen)

def wsHeaderBufferedBytes : WsHeaderVerdict → Nat
  | .acceptHeader n => n
  | .rejectTooBig   => 0

def wsHeaderAccepted : WsHeaderVerdict → Bool
  | .acceptHeader _ => true
  | .rejectTooBig   => false

/-- Buggy pre-CVE-2026-54274 reader skips the header-time check and buffers partial chunks
    whenever the frame is incomplete (`firstChunkLen < declaredLen`). -/
def wsCheckHeaderBeforeBufferBuggy (opcode : WsOpcode) (maxMsgSize partialLen declaredLen firstChunkLen : Nat) :
    WsHeaderVerdict :=
  let _ := opcode
  let _ := maxMsgSize
  let _ := partialLen
  .acceptHeader (Nat.min firstChunkLen declaredLen)

/-! ### H3: Unnegotiated WebSocket RSV1 Compression Rejection (CVE-2026-59881) -/

inductive WsRsvVerdict where
  | acceptFrame
  | protocolError
  deriving DecidableEq, Repr

/-- Exact `WebSocketReader._feed_data` reserved-bit gate (`reader_py.py:L434-L438`) paired with
    `client.py:_ws_connect` passing explicit `compress=bool(negotiatedCompress)` (`L1444`). -/
def wsValidateRsvBits (negotiatedCompress rsv1 rsv2 rsv3 : Bool) : WsRsvVerdict :=
  if rsv2 || rsv3 || (rsv1 && !negotiatedCompress) then
    .protocolError
  else
    .acceptFrame

def wsRsvAccepted : WsRsvVerdict → Bool
  | .acceptFrame   => true
  | .protocolError => false

/-- Buggy pre-CVE-2026-59881 client omitted `compress=...`, leaving `WebSocketReader` at
    default `compress = true` regardless of negotiation. -/
def wsValidateRsvBitsBuggy (negotiatedCompress _rsv1 rsv2 rsv3 : Bool) : WsRsvVerdict :=
  let _ := negotiatedCompress
  if rsv2 || rsv3 then
    .protocolError
  else
    .acceptFrame

end AiohttpCodeCert.Spec.WebSocket
