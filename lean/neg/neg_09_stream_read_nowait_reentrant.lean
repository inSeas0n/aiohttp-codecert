import AiohttpCodeCert

-- Negative control H09: buggy `while self._buffer:` drains re-entrantly refilled chunks (7 != 2).
theorem neg_09_buggy_stream_drain_bounded :
    (AiohttpCodeCert.Spec.DecompBody.streamReadNowaitDrainBuggy 2 5).1 = 2 := by
  decide
