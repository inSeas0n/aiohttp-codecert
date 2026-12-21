/-
  AiohttpCodeCert.Proofs.FormCookieProofs — Constructive Proofs for Pillar IV (H10-H12)
  Pure Init-only Lean 4.37.0 (zero Mathlib, axioms strictly <= {propext},
  zero Classical.choice, zero Quot.sound, zero sorryAx).
-/

import AiohttpCodeCert.Spec.SecuritySpec

namespace AiohttpCodeCert.Proofs.FormCookieProofs

open AiohttpCodeCert.Spec.FormCookie
open AiohttpCodeCert.Spec.SecuritySpec

/-! ### H10: Cumulative `BaseRequest.post` `client_max_size` (`CVE-2026-34517` + `CVE-2025-69228`) -/

private theorem checkMultipartChunksAux_rejects_excess (maxSize : Nat) (hpos : 0 < maxSize) :
    ∀ (chunks : List Nat) (acc : Nat),
      maxSize < acc + sumNats chunks →
      checkMultipartChunksAux maxSize acc chunks = .entityTooLarge maxSize := by
  intro chunks
  induction chunks with
  | nil =>
    intro acc hgt
    unfold checkMultipartChunksAux
    have hposB : decide (0 < maxSize) = true := decide_eq_true hpos
    have hgt' : maxSize < acc := by
      have hzero : acc + sumNats [] = acc := Nat.add_zero acc
      rw [hzero] at hgt
      exact hgt
    have hgtB : decide (maxSize < acc) = true := decide_eq_true hgt'
    rw [hposB, hgtB]
    rfl
  | cons c cs ih =>
    intro acc hgt
    unfold checkMultipartChunksAux
    dsimp only
    have hposB : decide (0 < maxSize) = true := decide_eq_true hpos
    rw [hposB]
    cases hnow : decide (maxSize < acc + c) with
    | true => rfl
    | false =>
      show checkMultipartChunksAux maxSize (acc + c) cs = .entityTooLarge maxSize
      apply ih (acc + c)
      show maxSize < (acc + c) + sumNats cs
      rw [Nat.add_assoc]
      exact hgt

private theorem checkMultipartChunksAux_accepted_le (maxSize : Nat) (hpos : 0 < maxSize) :
    ∀ (chunks : List Nat) (acc : Nat),
      multipartPostAccepted (checkMultipartChunksAux maxSize acc chunks) = true →
      multipartPostTotal (checkMultipartChunksAux maxSize acc chunks) ≤ maxSize := by
  intro chunks
  induction chunks with
  | nil =>
    intro acc hacc
    unfold checkMultipartChunksAux at hacc ⊢
    have hposB : decide (0 < maxSize) = true := decide_eq_true hpos
    rw [hposB] at hacc ⊢
    cases hgt : decide (maxSize < acc) with
    | true =>
      rw [hgt] at hacc
      exact Bool.noConfusion hacc
    | false =>
      have hnot : ¬ (maxSize < acc) := of_decide_eq_false hgt
      exact Nat.le_of_not_lt hnot
  | cons c cs ih =>
    intro acc hacc
    unfold checkMultipartChunksAux at hacc ⊢
    dsimp only at hacc ⊢
    have hposB : decide (0 < maxSize) = true := decide_eq_true hpos
    rw [hposB] at hacc ⊢
    cases hnow : decide (maxSize < acc + c) with
    | true =>
      rw [hnow] at hacc
      exact Bool.noConfusion hacc
    | false =>
      rw [hnow] at hacc
      exact ih (acc + c) hacc

/-- H10 (`CVE-2026-34517` + `CVE-2025-69228`): `BaseRequest.post` checks cumulative
    `payload.total_bytes > client_max_size` across all chunks and all fields, rejecting
    overflowing multi-field or single-field forms with `HTTPRequestEntityTooLarge`. -/
theorem h10_multipart_post_cumulative_max_size : H10_MultipartPostCumulativeMaxSize := by
  intro maxSize fields hpos
  unfold checkMultipartPostSize
  refine ⟨?_, ?_⟩
  · intro hgt
    apply checkMultipartChunksAux_rejects_excess maxSize hpos fields.flatten 0
    rw [Nat.zero_add]
    exact hgt
  · intro hacc
    exact checkMultipartChunksAux_accepted_le maxSize hpos fields.flatten 0 hacc

/-! ### H11: Explicit `ValueError` Guards Under `python -O` (`CVE-2025-69227`) -/

/-- H11 (`CVE-2025-69227`): Security validations on malformed EOF CRLF, missing multipart
    field names, and repeated EOF reads raise `ValueError` regardless of `debugMode` (`-O`). -/
theorem h11_security_checks_enforced_under_py_o : H11_SecurityChecksEnforcedUnderPyO := by
  refine ⟨?_, ?_, ?_⟩
  · intro dbg bs hbad
    unfold checkMultipartEofCrlf
    rw [hbad]
    rfl
  · intro dbg
    rfl
  · intro dbg n hgt
    unfold checkMultipartEofCount
    have hnot : decide (n ≤ 2) = false := decide_eq_false (Nat.not_le_of_gt hgt)
    rw [hnot]
    rfl

/-! ### H12: `_RestrictedCookieUnpickler` Allowlist Enforcement (`CVE-2026-34993`) -/

private theorem bool_and_left {a b : Bool} (h : (a && b) = true) : a = true := by
  cases a with
  | true => rfl
  | false => exact Bool.noConfusion h

private theorem bool_and_right {a b : Bool} (h : (a && b) = true) : b = true := by
  cases a with
  | true => exact h
  | false => exact Bool.noConfusion h

/-- H12 (`CVE-2026-34993`): `_RestrictedCookieUnpickler.find_class` accepts a legacy pickle
    stream only when every referenced global lies strictly inside `_ALLOWED_CLASSES`. -/
theorem h12_cookiejar_restricted_unpickler : H12_CookieJarRestrictedUnpickler := by
  intro globals
  induction globals with
  | nil =>
    intro _ g hg
    cases hg
  | cons hd tl ih =>
    intro hacc g hg
    have hhd : isAllowedCookiePickleGlobal hd = true := bool_and_left hacc
    have htl : restrictedUnpicklerAccepts tl = true := bool_and_right hacc
    cases hg with
    | head => exact hhd
    | tail _ hmem => exact ih htl g hmem

end AiohttpCodeCert.Proofs.FormCookieProofs
