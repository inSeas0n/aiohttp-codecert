/-
  BugInjection.Historical.H08.Witness — CVE-2026-128127 (GHSA-24c4-3p7v-29cm)
  Upstream fix: a555ab698e08e9baea7386d5b4c0761cb8956fdd (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.DecompBody

namespace AiohttpCodeCert.BugInjection.Historical.H08

def h08Chunk : List Nat := [65, 66, 67, 68, 69]
def h08Extra : List Nat := [32, 32, 32, 32, 70, 71, 72]
def h08Size : Nat := 8

end AiohttpCodeCert.BugInjection.Historical.H08
