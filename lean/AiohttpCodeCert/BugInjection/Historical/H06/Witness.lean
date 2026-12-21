/-
  BugInjection.Historical.H06.Witness — CVE-2026-54273 (GHSA-4fvr-rgm6-gqmc)
  Upstream fix: dfdfa9d5aad5d21f91c79fb2ceeba0f8046cb6cf (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.HttpParser

namespace AiohttpCodeCert.BugInjection.Historical.H06

def h06MaxQueue : Nat := 4
def h06BurstCount : Nat := 8

end AiohttpCodeCert.BugInjection.Historical.H06
