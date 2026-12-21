import AiohttpCodeCert

-- Negative control H10: per-field size reset accepts 3x200=600 bytes over client_max_size=512.
theorem neg_10_buggy_multipart_rejects_cumulative :
    AiohttpCodeCert.Spec.FormCookie.checkMultipartPostSizeBuggy 512 [[200], [200], [200]] = .entityTooLarge 512 := by
  decide
