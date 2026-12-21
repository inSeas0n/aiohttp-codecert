import AiohttpCodeCert.Spec.WebSocket
import AiohttpCodeCert.BugInjection.Historical.H01.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H01

open AiohttpCodeCert.Spec.WebSocket

theorem h01_buggy_omits_ws_queue_overhead :
    ¬ (∀ (limit : Nat) (sizes : List Nat),
        (wsQueueFeedAllBuggy limit sizes).chargedBytes =
          (wsQueueFeedAllBuggy limit sizes).payloadBytes +
          (wsQueueFeedAllBuggy limit sizes).msgCount * WS_MSG_SIZE_OVERHEAD) := by
  intro h
  have hbad := h h01Limit h01ZeroSizedBurst
  exact Nat.noConfusion hbad

end AiohttpCodeCert.BugInjection.Historical.H01
