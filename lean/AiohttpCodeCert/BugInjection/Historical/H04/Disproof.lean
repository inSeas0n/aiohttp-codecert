import AiohttpCodeCert.Spec.HttpParser
import AiohttpCodeCert.BugInjection.Historical.H04.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H04

open AiohttpCodeCert.Spec.HttpParser

theorem h04_buggy_duplicates_parser_tail :
    ¬ (∀ (bufLen consumed : Nat) (queueFull upgraded : Bool),
        let res := parserPauseRemainderBuggy bufLen consumed queueFull upgraded
        0 < res.parserTailLen → res.returnedTailLen = 0) := by
  intro h
  have hbad := h h04BufLen h04Consumed true false (by decide)
  exact Nat.noConfusion hbad

end AiohttpCodeCert.BugInjection.Historical.H04
