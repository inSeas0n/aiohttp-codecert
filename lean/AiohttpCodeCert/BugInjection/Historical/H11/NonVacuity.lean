import AiohttpCodeCert.Spec.FormCookie
import AiohttpCodeCert.BugInjection.Historical.H11.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H11

open AiohttpCodeCert.Spec.FormCookie

theorem h11_clean_witness_nonvacuous :
    checkMultipartEofCrlf h11DebugOff h11MalformedTail = .valueError ∧
    checkMultipartFieldName h11DebugOff false = .valueError :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H11
