/-
  AiohttpCodeCert.Proofs.DecompBodyProofs — Constructive Proofs for Pillar III (H7-H9)
  Pure Init-only Lean 4.37.0 (zero Mathlib, axioms strictly <= {propext},
  zero Classical.choice, zero Quot.sound, zero sorryAx).
-/

import AiohttpCodeCert.Spec.SecuritySpec

namespace AiohttpCodeCert.Proofs.DecompBodyProofs

open AiohttpCodeCert.Spec.DecompBody
open AiohttpCodeCert.Spec.SecuritySpec

/-! ### H7: DeflateBuffer Bounded `max_length` Decompression (`CVE-2025-69223`) -/

/-- H7 (`CVE-2025-69223`): Every `DeflateBuffer.feed_data` call emits at most
    `max(maxDecompressSize, lowWater)` bytes and flags `dataAvailable = true` when truncated. -/
theorem h07_deflate_max_length_bounded : H07_DeflateMaxLengthBounded := by
  intro maxDecomp lowWater avail
  unfold deflateFeedStep
  dsimp only
  refine ⟨Nat.min_le_right avail (deflateEffectiveMaxLen maxDecomp lowWater), ?_⟩
  intro hgt
  exact decide_eq_true hgt

/-! ### H8: Base64 Multipart Chunk Size Cap & Byte Conservation (`CVE-2026-128127`) -/

private theorem stripTrailingB64Rev_len (revBs : List Nat) :
    ∀ rem : Nat,
      (stripTrailingB64Rev rem revBs).1.length + (stripTrailingB64Rev rem revBs).2.length = revBs.length := by
  induction revBs with
  | nil =>
    intro rem
    cases rem <;> rfl
  | cons b tl ih =>
    intro rem
    cases rem with
    | zero =>
      show (b :: tl).length + 0 = (b :: tl).length
      exact Nat.add_zero (b :: tl).length
    | succ r =>
      unfold stripTrailingB64Rev
      cases isBase64Byte b with
      | true =>
        show (stripTrailingB64Rev r tl).1.length + ((stripTrailingB64Rev r tl).2 ++ [b]).length = tl.length + 1
        rw [List.length_append]
        show (stripTrailingB64Rev r tl).1.length + ((stripTrailingB64Rev r tl).2.length + 1) = tl.length + 1
        rw [← Nat.add_assoc, ih r]
      | false =>
        show (stripTrailingB64Rev (r + 1) tl).1.length + ((stripTrailingB64Rev (r + 1) tl).2 ++ [b]).length = tl.length + 1
        rw [List.length_append]
        show (stripTrailingB64Rev (r + 1) tl).1.length + ((stripTrailingB64Rev (r + 1) tl).2.length + 1) = tl.length + 1
        rw [← Nat.add_assoc, ih (r + 1)]

private theorem list_take_len_le (xs : List Nat) (n : Nat) :
    (xs.take n).length ≤ n := by
  rw [List.length_take]
  exact Nat.min_le_left n xs.length

private theorem list_take_drop_len (xs : List Nat) (n : Nat) :
    (xs.take n).length + (xs.drop n).length = xs.length := by
  rw [← List.length_append, List.take_append_drop]

private theorem align_after_cap (capped overflow : List Nat) (size origLen : Nat)
    (hcapLe : capped.length ≤ size)
    (hsum : capped.length + overflow.length = origLen) :
    let rem := countBase64Bytes capped % 4
    let res : AlignB64Result :=
      if decide (rem = 0) || false then
        { outChunk := capped, carry := overflow }
      else
        let p := stripTrailingB64Rev rem capped.reverse
        let kept := p.1.reverse
        if kept.isEmpty then
          { outChunk := capped, carry := overflow }
        else
          { outChunk := kept, carry := p.2 ++ overflow }
    res.outChunk.length ≤ size ∧ res.outChunk.length + res.carry.length = origLen := by
  dsimp only
  cases hrem : decide (countBase64Bytes capped % 4 = 0) with
  | true =>
    exact ⟨hcapLe, hsum⟩
  | false =>
    have hsplit := stripTrailingB64Rev_len capped.reverse (countBase64Bytes capped % 4)
    rw [List.length_reverse] at hsplit
    cases hempty : (stripTrailingB64Rev (countBase64Bytes capped % 4) capped.reverse).1.reverse.isEmpty with
    | true =>
      exact ⟨hcapLe, hsum⟩
    | false =>
      have hkeptLeCap :
          (stripTrailingB64Rev (countBase64Bytes capped % 4) capped.reverse).1.reverse.length ≤ capped.length := by
        rw [List.length_reverse]
        have h1 := Nat.le_add_right
          (stripTrailingB64Rev (countBase64Bytes capped % 4) capped.reverse).1.length
          (stripTrailingB64Rev (countBase64Bytes capped % 4) capped.reverse).2.length
        rw [hsplit] at h1
        exact h1
      refine ⟨Nat.le_trans hkeptLeCap hcapLe, ?_⟩
      show (stripTrailingB64Rev (countBase64Bytes capped % 4) capped.reverse).1.reverse.length +
           ((stripTrailingB64Rev (countBase64Bytes capped % 4) capped.reverse).2 ++ overflow).length = origLen
      rw [List.length_reverse, List.length_append, ← Nat.add_assoc, hsplit, hsum]

/-- H8 (`CVE-2026-128127`): Non-EOF `BodyPartReader._align_base64_chunk` strictly bounds returned
    chunk length to `<= size` and preserves every byte across `(outChunk, carry)`. -/
theorem h08_multipart_base64_chunk_capped : H08_MultipartBase64ChunkCapped := by
  intro chunk size
  unfold alignBase64Chunk
  cases hgt : decide (size < chunk.length) with
  | true =>
    exact align_after_cap (chunk.take size) (chunk.drop size) size chunk.length
      (list_take_len_le chunk size) (list_take_drop_len chunk size)
  | false =>
    have hnot : ¬ (size < chunk.length) := of_decide_eq_false hgt
    have hle : chunk.length ≤ size := Nat.le_of_not_lt hnot
    exact align_after_cap chunk [] size chunk.length hle (Nat.add_zero chunk.length)

/-! ### H9: `StreamReader._read_nowait(-1)` Re-entrant Refill Isolation (`CVE-2026-54278`) -/

/-- H9 (`CVE-2026-54278`): Snapshotting `count = len(self._buffer)` guarantees `_read_nowait(-1)`
    drains strictly `initialChunks` pre-existing chunks and leaves re-entrant refills buffered. -/
theorem h09_stream_read_nowait_reentrant_bounded : H09_StreamReadNowaitReentrantBounded := by
  intro initialChunks refillChunks
  unfold streamReadNowaitDrain
  refine ⟨rfl, ?_⟩
  intro hpos
  have hp : decide (0 < initialChunks) = true := decide_eq_true hpos
  rw [hp]
  rfl

end AiohttpCodeCert.Proofs.DecompBodyProofs
