import AiohttpCodeCert.Spec.HttpParser
import AiohttpCodeCert.BugInjection.Historical.H05.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H05

open AiohttpCodeCert.Spec.HttpParser

theorem h05_buggy_never_pauses_upgraded_tail :
    ¬ (∀ (st : UpgradedTailState) (chunkLen : Nat),
        0 < chunkLen →
        st.readBufsize ≤ st.tailLen + chunkLen →
        (upgradedTailStepBuggy st chunkLen).bufferPaused = true) := by
  intro h
  have hbad := h h05InitState h05ChunkLen (by decide) (by decide)
  exact Bool.noConfusion hbad

end AiohttpCodeCert.BugInjection.Historical.H05
