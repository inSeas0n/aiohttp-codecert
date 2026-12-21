/-
  BugInjection.Historical.H04.Witness — CVE-2026-128130 (GHSA-28qf-cpwq-vmc2)
  Upstream fix: 47babd8c23ca79e2bae6cc8dcb5752b61e369fc7 (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.HttpParser

namespace AiohttpCodeCert.BugInjection.Historical.H04

def h04BufLen : Nat := 135
def h04Consumed : Nat := 54

end AiohttpCodeCert.BugInjection.Historical.H04
