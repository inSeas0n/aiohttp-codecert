/-
  AiohttpCodeCert.Proofs.WebSocketProofs — Constructive Proofs for Pillar I (H1-H3)
  Pure Init-only Lean 4.37.0 (zero Mathlib, axioms strictly <= {propext},
  zero Classical.choice, zero Quot.sound, zero sorryAx).
-/

import AiohttpCodeCert.Spec.SecuritySpec

namespace AiohttpCodeCert.Proofs.WebSocketProofs

open ConstellationCore.Protocol
open ConstellationCore.ByteSec
open AiohttpCodeCert.Spec.WebSocket
open AiohttpCodeCert.Spec.SecuritySpec

/-! ### H1: WebSocketDataQueue Overhead & Reading Pause (`CVE-2026-128132`) -/

private theorem h1_inv_init (limit : Nat) (st : WsQueueState)
    (hinit : (h1WsQueueTransSys limit).init st) :
    st.chargedBytes = st.payloadBytes + st.msgCount * WS_MSG_SIZE_OVERHEAD ∧
    (st.queueLimit < st.chargedBytes → st.readingPaused = true) := by
  rcases hinit with ⟨hch, hmc, hpl, _, _⟩
  refine ⟨?_, ?_⟩
  · rw [hch, hpl, hmc]
    rfl
  · intro hgt
    rw [hch] at hgt
    exact False.elim (Nat.not_lt_zero st.queueLimit hgt)

private theorem h1_inv_step (limit : Nat) (s s' : WsQueueState)
    (hinv : s.chargedBytes = s.payloadBytes + s.msgCount * WS_MSG_SIZE_OVERHEAD ∧
            (s.queueLimit < s.chargedBytes → s.readingPaused = true))
    (hstep : (h1WsQueueTransSys limit).step s s') :
    s'.chargedBytes = s'.payloadBytes + s'.msgCount * WS_MSG_SIZE_OVERHEAD ∧
    (s'.queueLimit < s'.chargedBytes → s'.readingPaused = true) := by
  rcases hstep with ⟨msgSize, rfl⟩
  unfold wsQueueFeedStep
  dsimp only
  refine ⟨?_, ?_⟩
  · rw [hinv.1]
    rw [Nat.succ_mul]
    rw [← Nat.add_assoc, ← Nat.add_assoc]
    rw [Nat.add_right_comm s.payloadBytes (s.msgCount * WS_MSG_SIZE_OVERHEAD) msgSize]
  · intro hgt
    have hdec : decide (s.queueLimit < s.chargedBytes + (msgSize + WS_MSG_SIZE_OVERHEAD)) = true :=
      decide_eq_true hgt
    rw [hdec]
    cases s.readingPaused <;> rfl

/-- H1 (`CVE-2026-128132`): Every reachable `WebSocketDataQueue` state charges exact
    per-message `MSG_SIZE_OVERHEAD = 128` bytes and pauses reading once `chargedBytes > queueLimit`. -/
theorem h01_ws_queue_overhead_pause : H01_WsQueueOverheadPause := by
  intro limit st hreach
  exact inv_holds_all_reachable (h1WsQueueTransSys limit)
    (fun s => s.chargedBytes = s.payloadBytes + s.msgCount * WS_MSG_SIZE_OVERHEAD ∧
              (s.queueLimit < s.chargedBytes → s.readingPaused = true))
    ⟨h1_inv_init limit, h1_inv_step limit⟩
    st hreach

/-! ### H2: WebSocketReader Header-Time Oversize Rejection (`CVE-2026-54274`) -/

/-- H2 (`CVE-2026-54274`): Oversized data frames (`partialLen + declaredLen >= maxMsgSize`)
    are rejected at header parse (`rejectTooBig`) with `0` payload bytes buffered. -/
theorem h02_ws_header_oversize_rejected : H02_WsHeaderOversizeRejected := by
  intro op maxMsgSize partialLen declaredLen chunkLen hop hpos hge
  have hposB : decide (0 < maxMsgSize) = true := decide_eq_true hpos
  have hnotIn : sliceInBounds (partialLen + 1) declaredLen maxMsgSize = false := by
    unfold sliceInBounds
    apply decide_eq_false
    intro hle
    have hgt : maxMsgSize < partialLen + 1 + declaredLen := by
      have h1 : partialLen + 1 + declaredLen = (partialLen + declaredLen) + 1 := by
        rw [Nat.add_right_comm]
      rw [h1]
      exact Nat.lt_succ_of_le hge
    exact Nat.not_lt_of_ge hle hgt
  have heq : wsCheckHeaderBeforeBuffer op maxMsgSize partialLen declaredLen chunkLen = .rejectTooBig := by
    unfold wsCheckHeaderBeforeBuffer
    rw [hposB, hop, hnotIn]
    rfl
  refine ⟨heq, ?_⟩
  rw [heq]
  rfl

/-! ### H3: Unnegotiated WebSocket RSV1 Compression Rejection (`CVE-2026-59881`) -/

/-- H3 (`CVE-2026-59881`): Without negotiated `permessage-deflate` (`compress = false`),
    any frame with `RSV1 = 1` fails closed with `WSCloseCode.PROTOCOL_ERROR`. -/
theorem h03_ws_unnegotiated_rsv1_rejected : H03_WsUnnegotiatedRsv1Rejected := by
  intro rsv2 rsv3
  unfold wsValidateRsvBits
  cases rsv2 <;> cases rsv3 <;> rfl

end AiohttpCodeCert.Proofs.WebSocketProofs
