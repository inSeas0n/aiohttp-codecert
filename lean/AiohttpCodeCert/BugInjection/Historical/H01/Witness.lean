/-
  BugInjection.Historical.H01.Witness — CVE-2026-128132 (GHSA-5rmc-48h2-hvcm)
  Upstream fix: 0ae507423f681161efa77d20052b4054397c7fb6 (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.WebSocket

namespace AiohttpCodeCert.BugInjection.Historical.H01

open AiohttpCodeCert.Spec.WebSocket

def h01Limit : Nat := 256
def h01ZeroSizedBurst : List Nat := [0, 0, 0, 0, 0]

end AiohttpCodeCert.BugInjection.Historical.H01
