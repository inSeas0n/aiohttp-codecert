import AiohttpCodeCert

-- Negative control H05: buggy RequestHandler never pauses reading when upgraded `_message_tail` exceeds `_read_bufsize`.
theorem neg_05_buggy_upgraded_tail_pauses :
    (AiohttpCodeCert.Spec.HttpParser.upgradedTailStepBuggy ⟨0, 256, false⟩ 512).bufferPaused = true := by
  decide
