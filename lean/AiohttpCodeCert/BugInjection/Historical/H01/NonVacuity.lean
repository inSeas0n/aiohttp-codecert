import AiohttpCodeCert.Spec.WebSocket
import AiohttpCodeCert.BugInjection.Historical.H01.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H01

open AiohttpCodeCert.Spec.WebSocket

theorem h01_clean_witness_nonvacuous :
    (wsQueueFeedAll h01Limit h01ZeroSizedBurst).chargedBytes = 640 ∧
    (wsQueueFeedAll h01Limit h01ZeroSizedBurst).readingPaused = true :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H01
