/-
  BugInjection.Historical.H07.Witness — CVE-2025-69223 (GHSA-6mq8-rvhq-8wgg)
  Upstream fix: 2b920c39002cee0ec5b402581779bbaaf7c9138a (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.DecompBody

namespace AiohttpCodeCert.BugInjection.Historical.H07

def h07MaxDecomp : Nat := 4096
def h07LowWater : Nat := 4096
def h07BombExpanded : Nat := 65536

end AiohttpCodeCert.BugInjection.Historical.H07
