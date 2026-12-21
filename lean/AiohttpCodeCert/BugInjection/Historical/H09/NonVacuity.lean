import AiohttpCodeCert.Spec.DecompBody
import AiohttpCodeCert.BugInjection.Historical.H09.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H09

open AiohttpCodeCert.Spec.DecompBody

theorem h09_clean_witness_nonvacuous :
    streamReadNowaitDrain h09InitialChunks h09RefillChunks = (2, 5) :=
  rfl

end AiohttpCodeCert.BugInjection.Historical.H09
