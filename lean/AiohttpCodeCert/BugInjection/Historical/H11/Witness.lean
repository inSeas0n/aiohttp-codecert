/-
  BugInjection.Historical.H11.Witness — CVE-2025-69227 (GHSA-jj3x-wxrx-4x23)
  Upstream fix: bc1319ec3cbff9438a758951a30907b072561259 (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.FormCookie

namespace AiohttpCodeCert.BugInjection.Historical.H11

def h11DebugOff : Bool := false
def h11MalformedTail : List Nat := [88, 88]

end AiohttpCodeCert.BugInjection.Historical.H11
