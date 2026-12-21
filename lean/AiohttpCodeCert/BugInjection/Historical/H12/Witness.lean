/-
  BugInjection.Historical.H12.Witness — CVE-2026-34993 (GHSA-jg22-mg44-37j8)
  Upstream fix: dcf40f30637e8752c76781cf6703b5a236749a00 (aiohttp v3.14.5)
-/
import AiohttpCodeCert.Spec.FormCookie

namespace AiohttpCodeCert.BugInjection.Historical.H12

open AiohttpCodeCert.Spec.FormCookie

def h12DisallowedStream : List PickleGlobal := [.builtinsChr]
def h12AllowedStream : List PickleGlobal := [.collectionsDefaultdict, .httpCookiesSimpleCookie, .httpCookiesMorsel]

end AiohttpCodeCert.BugInjection.Historical.H12
