/-
  BugInjection.Historical.H09.Witness — CVE-2026-54278 (GHSA-g3cq-j2xw-wf74)
  Upstream fix: 4f7480e474cccc6a8cc2c92ad3f17a31dedf8232 (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.DecompBody

namespace AiohttpCodeCert.BugInjection.Historical.H09

def h09InitialChunks : Nat := 2
def h09RefillChunks : Nat := 5

end AiohttpCodeCert.BugInjection.Historical.H09
