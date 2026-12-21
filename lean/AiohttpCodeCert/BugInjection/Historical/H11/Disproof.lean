import AiohttpCodeCert.Spec.FormCookie
import AiohttpCodeCert.BugInjection.Historical.H11.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H11

open AiohttpCodeCert.Spec.FormCookie

theorem h11_buggy_strips_asserts_under_py_o :
    ¬ (∀ (dbg : Bool) (bs : List Nat),
        isExactCrLf bs = false →
        checkMultipartEofCrlfBuggy dbg bs = .valueError) := by
  intro h
  have hbad := h h11DebugOff h11MalformedTail rfl
  exact GuardOutcome.noConfusion hbad

end AiohttpCodeCert.BugInjection.Historical.H11
