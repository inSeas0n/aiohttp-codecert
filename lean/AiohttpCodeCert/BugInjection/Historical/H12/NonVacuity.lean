import AiohttpCodeCert.Spec.FormCookie
import AiohttpCodeCert.BugInjection.Historical.H12.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H12

open AiohttpCodeCert.Spec.FormCookie

theorem h12_clean_witness_nonvacuous :
    restrictedUnpicklerAccepts h12AllowedStream = true ∧
    restrictedUnpicklerAccepts h12DisallowedStream = false :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H12
