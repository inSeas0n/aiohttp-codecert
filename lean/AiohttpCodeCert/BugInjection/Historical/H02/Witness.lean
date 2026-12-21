/-
  BugInjection.Historical.H02.Witness — CVE-2026-54274 (GHSA-xcgm-r5h9-7989)
  Upstream fix: 14b6ee851fb16ec199acb950de0c82d476799e7d (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.WebSocket

namespace AiohttpCodeCert.BugInjection.Historical.H02

open AiohttpCodeCert.Spec.WebSocket

def h02MaxMsgSize : Nat := 256
def h02DeclaredLen : Nat := 512
def h02FirstChunkLen : Nat := 16

end AiohttpCodeCert.BugInjection.Historical.H02
