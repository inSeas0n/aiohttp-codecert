import AiohttpCodeCert.Spec.FormCookie
import AiohttpCodeCert.BugInjection.Historical.H10.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H10

open AiohttpCodeCert.Spec.FormCookie

theorem h10_buggy_bypasses_cumulative_post_max_size :
    ¬ (∀ (maxSize : Nat) (fields : List (List Nat)),
        0 < maxSize →
        maxSize < sumNats fields.flatten →
        checkMultipartPostSizeBuggy maxSize fields = .entityTooLarge maxSize) := by
  intro h
  have hbad := h h10MaxSize h10MultiFields (by decide) (by decide)
  exact MultipartSizeOutcome.noConfusion hbad

end AiohttpCodeCert.BugInjection.Historical.H10
