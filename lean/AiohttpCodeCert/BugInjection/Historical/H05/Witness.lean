/-
  BugInjection.Historical.H05.Witness — CVE-2026-128129 (GHSA-pw86-h8fm-j323)
  Upstream fix: 3d850ee9b92573c7e913821cbcb96005beb3f4df (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.HttpParser

namespace AiohttpCodeCert.BugInjection.Historical.H05

open AiohttpCodeCert.Spec.HttpParser

def h05ReadBufsize : Nat := 256
def h05InitState : UpgradedTailState := ⟨0, h05ReadBufsize, false⟩
def h05ChunkLen : Nat := 512

end AiohttpCodeCert.BugInjection.Historical.H05
