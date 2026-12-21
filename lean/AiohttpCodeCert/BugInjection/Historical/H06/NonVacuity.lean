import AiohttpCodeCert.Spec.HttpParser
import AiohttpCodeCert.BugInjection.Historical.H06.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H06

open AiohttpCodeCert.Spec.HttpParser

theorem h06_clean_witness_nonvacuous :
    (pipelineFeedN h06MaxQueue h06BurstCount).inFlight = 4 ∧
    (pipelineFeedN h06MaxQueue h06BurstCount).bufferPaused = true :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H06
