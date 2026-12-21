/-
  BugInjection.Historical.H03.Witness — CVE-2026-59881 (GHSA-mq44-7p77-q5h7)
  Upstream fix: 47fb6ae354d4fa22048f4dbe7dbf82b625f0a2f6 (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.WebSocket

namespace AiohttpCodeCert.BugInjection.Historical.H03

def h03NegotiatedCompress : Bool := false
def h03Rsv1 : Bool := true

end AiohttpCodeCert.BugInjection.Historical.H03
