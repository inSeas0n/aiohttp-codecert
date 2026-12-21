import AiohttpCodeCert

-- Negative control H04: buggy HttpParser omitting `data = EMPTY` returns duplicate tail bytes.
theorem neg_04_buggy_tail_empty :
    (AiohttpCodeCert.Spec.HttpParser.parserPauseRemainderBuggy 135 54 true false).returnedTailLen = 0 := by
  decide
