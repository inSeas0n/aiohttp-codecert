import AiohttpCodeCert.Spec.FormCookie
import AiohttpCodeCert.BugInjection.Historical.H12.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H12

open AiohttpCodeCert.Spec.FormCookie

theorem h12_buggy_unpickles_disallowed_global :
    ¬ (∀ (globals : List PickleGlobal),
        unrestrictedUnpicklerAccepts globals = true →
        ∀ g, g ∈ globals → isAllowedCookiePickleGlobal g = true) := by
  intro h
  have hbad := h h12DisallowedStream rfl .builtinsChr (List.Mem.head [])
  exact Bool.noConfusion hbad

end AiohttpCodeCert.BugInjection.Historical.H12
