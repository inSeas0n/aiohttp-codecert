import AiohttpCodeCert.Spec.DecompBody
import AiohttpCodeCert.BugInjection.Historical.H08.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H08

open AiohttpCodeCert.Spec.DecompBody

theorem h08_clean_witness_nonvacuous :
    (alignBase64Chunk h08Chunk h08Size false).outChunk = [65, 66, 67, 68] ∧
    (alignBase64Chunk h08Chunk h08Size false).carry = [69] :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H08
