import AiohttpCodeCert.Spec.DecompBody
import AiohttpCodeCert.BugInjection.Historical.H07.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H07

open AiohttpCodeCert.Spec.DecompBody

theorem h07_buggy_expands_deflate_unboundedly :
    ¬ (∀ (maxDec lowW avail : Nat),
        (deflateFeedStepBuggy maxDec lowW avail).1 ≤ deflateEffectiveMaxLen maxDec lowW) := by
  intro h
  have hbad := h h07MaxDecomp h07LowWater h07BombExpanded
  exact (by decide : ¬ (65536 ≤ 4096)) hbad

end AiohttpCodeCert.BugInjection.Historical.H07
