/-
  AiohttpCodeCert.Spec.HttpParser — Pillar II: HTTP/1 Parser & Protocol Backpressure (H4-H6)
  Anchors in aio-libs/aiohttp v3.14.5 (f17c631bddcfd4ec712342db28f1d3381a3fec71):
    - H4 (CVE-2026-128130): aiohttp/http_parser.py (HttpParser.feed_data L386-L389 `data = EMPTY`),
                            aiohttp/web_protocol.py (finish_response L817)
    - H5 (CVE-2026-128129): aiohttp/web_protocol.py (RequestHandler.data_received L476-L482 `_read_bufsize`)
    - H6 (CVE-2026-54273):  aiohttp/http_parser.py (L379-L389 `_msg_in_flight >= _max_msg_queue_size`),
                            aiohttp/base_protocol.py (L76 `_pause_reading_for_buffer`),
                            aiohttp/web_protocol.py (L465-L469)
  Pure Init-only Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/

import Vendor.ConstellationCoreSingle

namespace AiohttpCodeCert.Spec.HttpParser

open ConstellationCore.Protocol
open ConstellationCore.ByteSec

/-! ### H4: Disjoint Parser Tail vs. Returned Tail Ownership (CVE-2026-128130) -/

/-- Result of `HttpParser.feed_data` on a buffer of length `bufLen` stopped at offset `consumed`. -/
structure FeedTailOutcome where
  parserTailLen   : Nat
  returnedTailLen : Nat
  deriving DecidableEq, Repr

/-- Exact `HttpParser.feed_data` pause/remainder ownership (`http_parser.py:L386-L389`, `L608-L613`):
    when queue-full pause moves `data[consumed:]` into `self._tail`, `data = EMPTY` clears the
    returned tail so `returnedTailLen = 0` and bytes are never duplicated into `_message_tail`. -/
def parserPauseRemainder (bufLen consumed : Nat) (queueFull upgraded : Bool) : FeedTailOutcome :=
  if sliceInBounds 0 consumed bufLen then
    let rem := bufLen - consumed
    if upgraded then
      { parserTailLen := 0, returnedTailLen := rem }
    else if queueFull then
      { parserTailLen := rem, returnedTailLen := 0 }
    else
      { parserTailLen := 0, returnedTailLen := 0 }
  else
    { parserTailLen := 0, returnedTailLen := 0 }

/-- Buggy pre-CVE-2026-128130 `feed_data` forgot `data = EMPTY` before `break`, returning the
    exact same remainder bytes already stored in `self._tail`. -/
def parserPauseRemainderBuggy (bufLen consumed : Nat) (queueFull upgraded : Bool) : FeedTailOutcome :=
  if sliceInBounds 0 consumed bufLen then
    let rem := bufLen - consumed
    if upgraded then
      { parserTailLen := 0, returnedTailLen := rem }
    else if queueFull then
      { parserTailLen := rem, returnedTailLen := rem }
    else
      { parserTailLen := 0, returnedTailLen := 0 }
  else
    { parserTailLen := 0, returnedTailLen := 0 }

/-! ### H5: Upgraded Transport `_message_tail` Backpressure at `_read_bufsize` (CVE-2026-128129) -/

structure UpgradedTailState where
  tailLen      : Nat
  readBufsize  : Nat
  bufferPaused : Bool
  deriving DecidableEq, Repr

/-- Single `RequestHandler.data_received(data)` step while `self._upgraded = True` and
    `self._payload_parser is None` (`web_protocol.py:L476-L482`). -/
def upgradedTailStep (st : UpgradedTailState) (chunkLen : Nat) : UpgradedTailState :=
  if decide (0 < chunkLen) then
    let nextLen := st.tailLen + chunkLen
    let nextPaused := st.bufferPaused || decide (st.readBufsize ≤ nextLen)
    { tailLen := nextLen, readBufsize := st.readBufsize, bufferPaused := nextPaused }
  else
    st

/-- `RequestHandler._resume_reading_if_drained()` guard (`web_protocol.py:L492-L495`):
    never clears `_buffer_paused` while `tailLen > 0` and `tailLen >= readBufsize`. -/
def upgradedResumeStep (st : UpgradedTailState) : UpgradedTailState :=
  if decide (0 < st.tailLen) && decide (st.readBufsize ≤ st.tailLen) then
    st
  else
    { st with bufferPaused := false }

def upgradedTailFeedAll (readBufsize : Nat) (chunks : List Nat) : UpgradedTailState :=
  chunks.foldl upgradedTailStep { tailLen := 0, readBufsize := readBufsize, bufferPaused := false }

def h5UpgradedTailTransSys (readBufsize : Nat) : TransSys UpgradedTailState where
  init s := s.tailLen = 0 ∧ s.readBufsize = readBufsize ∧ s.bufferPaused = false
  step s s' := (∃ chunkLen : Nat, s' = upgradedTailStep s chunkLen) ∨ s' = upgradedResumeStep s

/-- Buggy pre-CVE-2026-128129 handler appended to `_message_tail` without pausing the transport. -/
def upgradedTailStepBuggy (st : UpgradedTailState) (chunkLen : Nat) : UpgradedTailState :=
  if decide (0 < chunkLen) then
    { st with tailLen := st.tailLen + chunkLen }
  else
    st

/-! ### H6: Pipelined HTTP/1 Request Queue Bound & Transport Pause (CVE-2026-54273) -/

/-- Exact default `MAX_MSG_QUEUE_SIZE = 32` from `aiohttp/web_protocol.py:L47`. -/
def MAX_MSG_QUEUE_SIZE : Nat := 32

structure PipelineQueueState where
  inFlight     : Nat
  maxQueueSize : Nat
  stashedMsgs  : Nat
  bufferPaused : Bool
  deriving DecidableEq, Repr

/-- Single pipelined HTTP/1 request arrival through `HttpRequestParser.feed_data` +
    `RequestHandler.data_received` (`http_parser.py:L381`, `web_protocol.py:L467`). -/
def pipelineArrivalStep (st : PipelineQueueState) : PipelineQueueState :=
  if decide (0 < st.maxQueueSize) && decide (st.maxQueueSize ≤ st.inFlight) then
    { st with stashedMsgs := st.stashedMsgs + 1, bufferPaused := true }
  else
    let nextInFlight := st.inFlight + 1
    let nextPaused := st.bufferPaused || (decide (0 < st.maxQueueSize) && decide (st.maxQueueSize ≤ nextInFlight))
    { st with inFlight := nextInFlight, bufferPaused := nextPaused }

def pipelineFeedN (maxQueueSize : Nat) : Nat → PipelineQueueState
  | 0 => { inFlight := 0, maxQueueSize := maxQueueSize, stashedMsgs := 0, bufferPaused := false }
  | n + 1 => pipelineArrivalStep (pipelineFeedN maxQueueSize n)

def h6PipelineTransSys (maxQueueSize : Nat) : TransSys PipelineQueueState where
  init s := s.inFlight = 0 ∧ s.maxQueueSize = maxQueueSize ∧ s.stashedMsgs = 0 ∧ s.bufferPaused = false
  step s s' := s' = pipelineArrivalStep s

/-- Buggy pre-CVE-2026-54273 parser emitted every pipelined request unboundedly without pausing. -/
def pipelineArrivalStepBuggy (st : PipelineQueueState) : PipelineQueueState :=
  { st with inFlight := st.inFlight + 1 }

def pipelineFeedNBuggy (maxQueueSize : Nat) : Nat → PipelineQueueState
  | 0 => { inFlight := 0, maxQueueSize := maxQueueSize, stashedMsgs := 0, bufferPaused := false }
  | n + 1 => pipelineArrivalStepBuggy (pipelineFeedNBuggy maxQueueSize n)

end AiohttpCodeCert.Spec.HttpParser
