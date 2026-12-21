/-
  AiohttpCodeCert.Proofs.HttpParserProofs — Constructive Proofs for Pillar II (H4-H6)
  Pure Init-only Lean 4.37.0 (zero Mathlib, axioms strictly <= {propext},
  zero Classical.choice, zero Quot.sound, zero sorryAx).
-/

import AiohttpCodeCert.Spec.SecuritySpec

namespace AiohttpCodeCert.Proofs.HttpParserProofs

open ConstellationCore.Protocol
open ConstellationCore.ByteSec
open AiohttpCodeCert.Spec.HttpParser
open AiohttpCodeCert.Spec.SecuritySpec

/-! ### H4: Disjoint Parser Tail vs. Returned Tail Ownership (`CVE-2026-128130`) -/

/-- H4 (`CVE-2026-128130`): Whenever `HttpParser.feed_data` stores remainder bytes in `self._tail`,
    it clears `data = EMPTY` so returned tail length is `0`, and combined tail bytes never exceed `bufLen`. -/
theorem h04_http_tail_no_duplicate_replay : H04_HttpTailNoDuplicateReplay := by
  intro bufLen consumed queueFull upgraded
  unfold parserPauseRemainder
  cases hsb : sliceInBounds 0 consumed bufLen with
  | false =>
    exact ⟨fun h => False.elim (Nat.not_lt_zero 0 h), Nat.zero_le bufLen⟩
  | true =>
    have hsubLe : bufLen - consumed ≤ bufLen := Nat.sub_le bufLen consumed
    cases upgraded with
    | true =>
      refine ⟨fun h => False.elim (Nat.not_lt_zero 0 h), ?_⟩
      show 0 + (bufLen - consumed) ≤ bufLen
      rw [Nat.zero_add]
      exact hsubLe
    | false =>
      cases queueFull with
      | true =>
        refine ⟨fun _ => rfl, ?_⟩
        show (bufLen - consumed) + 0 ≤ bufLen
        rw [Nat.add_zero]
        exact hsubLe
      | false =>
        exact ⟨fun h => False.elim (Nat.not_lt_zero 0 h), Nat.zero_le bufLen⟩

/-! ### H5: Upgraded Transport `_message_tail` Backpressure (`CVE-2026-128129`) -/

private theorem h5_inv_init (readBufsize : Nat) (st : UpgradedTailState)
    (hinit : (h5UpgradedTailTransSys readBufsize).init st) :
    0 < st.tailLen → st.readBufsize ≤ st.tailLen → st.bufferPaused = true := by
  rcases hinit with ⟨hlen, _, _⟩
  intro hpos _
  rw [hlen] at hpos
  exact False.elim (Nat.not_lt_zero 0 hpos)

private theorem h5_inv_step (readBufsize : Nat) (s s' : UpgradedTailState)
    (hinv : 0 < s.tailLen → s.readBufsize ≤ s.tailLen → s.bufferPaused = true)
    (hstep : (h5UpgradedTailTransSys readBufsize).step s s') :
    0 < s'.tailLen → s'.readBufsize ≤ s'.tailLen → s'.bufferPaused = true := by
  cases hstep with
  | inl hfeed =>
    rcases hfeed with ⟨chunkLen, rfl⟩
    unfold upgradedTailStep
    cases hc : decide (0 < chunkLen) with
    | false =>
      exact hinv
    | true =>
      intro _ hge
      have hge' : s.readBufsize ≤ s.tailLen + chunkLen := hge
      show (s.bufferPaused || decide (s.readBufsize ≤ s.tailLen + chunkLen)) = true
      rw [decide_eq_true hge']
      cases s.bufferPaused <;> rfl
  | inr hres =>
    rw [hres]
    unfold upgradedResumeStep
    cases hp : decide (0 < s.tailLen) with
    | false =>
      intro hpos _
      have hposS : 0 < s.tailLen := hpos
      exact False.elim (of_decide_eq_false hp hposS)
    | true =>
      cases hg : decide (s.readBufsize ≤ s.tailLen) with
      | false =>
        intro _ hge
        have hgeS : s.readBufsize ≤ s.tailLen := hge
        exact False.elim (of_decide_eq_false hg hgeS)
      | true =>
        intro hpos hge
        exact hinv hpos hge

/-- H5 (`CVE-2026-128129`): Every reachable upgraded `RequestHandler` state holds
    `_buffer_paused = true` whenever `_message_tail` is non-empty and reaches `_read_bufsize`. -/
theorem h05_upgraded_tail_pauses_at_bufsize : H05_UpgradedTailPausesAtBufsize := by
  intro readBufsize st hreach
  exact inv_holds_all_reachable (h5UpgradedTailTransSys readBufsize)
    (fun s => 0 < s.tailLen → s.readBufsize ≤ s.tailLen → s.bufferPaused = true)
    ⟨h5_inv_init readBufsize, h5_inv_step readBufsize⟩
    st hreach

/-! ### H6: Pipelined HTTP/1 Request Queue Bound & Transport Pause (`CVE-2026-54273`) -/

private theorem h6_inv_init (maxQueueSize : Nat) (hpos : 0 < maxQueueSize) (st : PipelineQueueState)
    (hinit : (h6PipelineTransSys maxQueueSize).init st) :
    st.maxQueueSize = maxQueueSize ∧
    st.inFlight ≤ maxQueueSize ∧
    (maxQueueSize ≤ st.inFlight → st.bufferPaused = true) := by
  rcases hinit with ⟨hif, hmq, _, _⟩
  refine ⟨hmq, ?_, ?_⟩
  · rw [hif]
    exact Nat.zero_le maxQueueSize
  · intro hge
    rw [hif] at hge
    exact False.elim (Nat.not_lt_of_ge hge hpos)

private theorem h6_inv_step (maxQueueSize : Nat) (hpos : 0 < maxQueueSize)
    (s s' : PipelineQueueState)
    (hinv : s.maxQueueSize = maxQueueSize ∧
            s.inFlight ≤ maxQueueSize ∧
            (maxQueueSize ≤ s.inFlight → s.bufferPaused = true))
    (hstep : (h6PipelineTransSys maxQueueSize).step s s') :
    s'.maxQueueSize = maxQueueSize ∧
    s'.inFlight ≤ maxQueueSize ∧
    (maxQueueSize ≤ s'.inFlight → s'.bufferPaused = true) := by
  rcases hinv with ⟨hmq, hle, _⟩
  rw [hstep]
  unfold pipelineArrivalStep
  have hposS : decide (0 < s.maxQueueSize) = true := by
    rw [hmq]
    exact decide_eq_true hpos
  rw [hposS]
  cases hfull : decide (s.maxQueueSize ≤ s.inFlight) with
  | true =>
    exact ⟨hmq, hle, fun _ => rfl⟩
  | false =>
    have hlt : s.inFlight < maxQueueSize := by
      have hnot : ¬ (s.maxQueueSize ≤ s.inFlight) := of_decide_eq_false hfull
      rw [hmq] at hnot
      exact Nat.lt_of_not_ge hnot
    have hsuccLe : s.inFlight + 1 ≤ maxQueueSize := Nat.succ_le_of_lt hlt
    refine ⟨hmq, hsuccLe, ?_⟩
    intro hge
    have hge' : maxQueueSize ≤ s.inFlight + 1 := hge
    show (s.bufferPaused || (true && decide (s.maxQueueSize ≤ s.inFlight + 1))) = true
    have hgeS : decide (s.maxQueueSize ≤ s.inFlight + 1) = true := by
      rw [hmq]
      exact decide_eq_true hge'
    rw [hgeS]
    cases s.bufferPaused <;> rfl

/-- H6 (`CVE-2026-54273`): Every reachable pipelined HTTP/1 connection bounds
    `_msg_in_flight <= _max_msg_queue_size` and pauses transport reading at the limit. -/
theorem h06_pipeline_queue_bounded_and_paused : H06_PipelineQueueBoundedAndPaused := by
  intro maxQueueSize st hpos hreach
  have hall := inv_holds_all_reachable (h6PipelineTransSys maxQueueSize)
    (fun s => s.maxQueueSize = maxQueueSize ∧
              s.inFlight ≤ maxQueueSize ∧
              (maxQueueSize ≤ s.inFlight → s.bufferPaused = true))
    ⟨h6_inv_init maxQueueSize hpos, h6_inv_step maxQueueSize hpos⟩
    st hreach
  exact ⟨hall.2.1, hall.2.2⟩

end AiohttpCodeCert.Proofs.HttpParserProofs
