import AiohttpCodeCert

-- Negative control H08: legacy unbounded base64 lookahead over-reads past requested chunk size=8.
theorem neg_08_buggy_base64_capped :
    (AiohttpCodeCert.Spec.DecompBody.alignBase64ChunkBuggy [65, 66, 67, 68, 69] [32, 32, 32, 32, 70, 71, 72] 8).length ≤ 8 := by
  decide
