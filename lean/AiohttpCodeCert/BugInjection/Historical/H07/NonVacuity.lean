import AiohttpCodeCert.Spec.DecompBody
import AiohttpCodeCert.BugInjection.Historical.H07.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H07

open AiohttpCodeCert.Spec.DecompBody

theorem h07_clean_witness_nonvacuous :
    deflateFeedStep h07MaxDecomp h07LowWater h07BombExpanded = (4096, true) ∧
    deflateFeedStep h07MaxDecomp h07LowWater 1024 = (1024, false) :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H07
