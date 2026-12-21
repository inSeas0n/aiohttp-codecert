import AiohttpCodeCert.Spec.DecompBody
import AiohttpCodeCert.BugInjection.Historical.H09.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H09

open AiohttpCodeCert.Spec.DecompBody

theorem h09_buggy_drains_reentrant_stream_refill :
    ¬ (∀ (initC refC : Nat),
        (streamReadNowaitDrainBuggy initC refC).1 = initC) := by
  intro h
  have hbad := h h09InitialChunks h09RefillChunks
  exact (by decide : ¬ (7 = 2)) hbad

end AiohttpCodeCert.BugInjection.Historical.H09
