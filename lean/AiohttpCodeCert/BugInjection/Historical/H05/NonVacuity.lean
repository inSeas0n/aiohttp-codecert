import AiohttpCodeCert.Spec.HttpParser
import AiohttpCodeCert.BugInjection.Historical.H05.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H05

open AiohttpCodeCert.Spec.HttpParser

theorem h05_clean_witness_nonvacuous :
    (upgradedTailStep h05InitState h05ChunkLen).bufferPaused = true ∧
    (upgradedTailStep h05InitState 64).bufferPaused = false :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H05
