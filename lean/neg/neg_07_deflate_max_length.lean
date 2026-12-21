import AiohttpCodeCert

-- Negative control H07: buggy DeflateBuffer omitting max_length expands full 65536 bytes past 4096 cap.
theorem neg_07_buggy_deflate_bounded :
    (AiohttpCodeCert.Spec.DecompBody.deflateFeedStepBuggy 4096 4096 65536).1 ≤ 4096 := by
  decide
