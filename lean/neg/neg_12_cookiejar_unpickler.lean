import AiohttpCodeCert

-- Negative control H12: unrestricted pickle.load accepts disallowed global `builtins.chr`.
theorem neg_12_buggy_unpickler_rejects_disallowed :
    AiohttpCodeCert.Spec.FormCookie.unrestrictedUnpicklerAccepts [.builtinsChr] = false := by
  decide
