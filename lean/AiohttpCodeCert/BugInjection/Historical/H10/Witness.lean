/-
  BugInjection.Historical.H10.Witness — CVE-2026-34517 (GHSA-3wq7-rqq7-wx6j) + CVE-2025-69228
  Upstream fixes: cbb774f38330563422ca0c413a71021d7b944145 + b7dbd35375aedbcd712cbae8ad513d56d11cce60
-/
import AiohttpCodeCert.Spec.FormCookie

namespace AiohttpCodeCert.BugInjection.Historical.H10

def h10MaxSize : Nat := 512
def h10MultiFields : List (List Nat) := [[200], [200], [200]]

end AiohttpCodeCert.BugInjection.Historical.H10
