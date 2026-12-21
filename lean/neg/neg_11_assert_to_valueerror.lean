import AiohttpCodeCert

-- Negative control H11: assert-based check silently succeeds under python -O (`debugMode = false`).
theorem neg_11_buggy_assert_enforced_under_py_o :
    AiohttpCodeCert.Spec.FormCookie.checkMultipartEofCrlfBuggy false [88, 88] = .valueError := by
  decide
