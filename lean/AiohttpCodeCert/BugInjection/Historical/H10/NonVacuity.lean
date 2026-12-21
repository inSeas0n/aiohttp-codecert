import AiohttpCodeCert.Spec.FormCookie
import AiohttpCodeCert.BugInjection.Historical.H10.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H10

open AiohttpCodeCert.Spec.FormCookie

theorem h10_clean_witness_nonvacuous :
    checkMultipartPostSize h10MaxSize h10MultiFields = .entityTooLarge 512 ∧
    checkMultipartPostSize h10MaxSize [[100], [100]] = .accepted 200 :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H10
