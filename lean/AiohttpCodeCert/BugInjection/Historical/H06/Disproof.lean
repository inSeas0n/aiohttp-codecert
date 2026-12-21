import AiohttpCodeCert.Spec.HttpParser
import AiohttpCodeCert.BugInjection.Historical.H06.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H06

open AiohttpCodeCert.Spec.HttpParser

theorem h06_buggy_allows_unbounded_pipeline_queue :
    ¬ (∀ (maxQ n : Nat),
        0 < maxQ →
        (pipelineFeedNBuggy maxQ n).inFlight ≤ maxQ) := by
  intro h
  have hbad := h h06MaxQueue h06BurstCount (by decide)
  exact (by decide : ¬ (8 ≤ 4)) hbad

end AiohttpCodeCert.BugInjection.Historical.H06
