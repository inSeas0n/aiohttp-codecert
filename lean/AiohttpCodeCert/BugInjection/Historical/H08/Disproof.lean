import AiohttpCodeCert.Spec.DecompBody
import AiohttpCodeCert.BugInjection.Historical.H08.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H08

open AiohttpCodeCert.Spec.DecompBody

theorem h08_buggy_overreads_base64_multipart :
    ¬ (∀ (chunk extra : List Nat) (size : Nat),
        (alignBase64ChunkBuggy chunk extra size).length ≤ size) := by
  intro h
  have hbad := h h08Chunk h08Extra h08Size
  exact (by decide : ¬ (12 ≤ 8)) hbad

end AiohttpCodeCert.BugInjection.Historical.H08
