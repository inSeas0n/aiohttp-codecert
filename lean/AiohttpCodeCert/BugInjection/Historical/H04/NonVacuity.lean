import AiohttpCodeCert.Spec.HttpParser
import AiohttpCodeCert.BugInjection.Historical.H04.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H04

open AiohttpCodeCert.Spec.HttpParser

theorem h04_clean_witness_nonvacuous :
    (parserPauseRemainder h04BufLen h04Consumed true false).parserTailLen = 81 ∧
    (parserPauseRemainder h04BufLen h04Consumed true false).returnedTailLen = 0 :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H04
