import AiohttpCodeCert.Spec.WebSocket
import AiohttpCodeCert.BugInjection.Historical.H02.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H02

open AiohttpCodeCert.Spec.WebSocket

theorem h02_buggy_buffers_oversized_ws_header :
    ¬ (∀ (op : WsOpcode) (maxSz partLen declLen chunkLen : Nat),
        isDataOpcode op = true →
        0 < maxSz →
        maxSz ≤ partLen + declLen →
        wsCheckHeaderBeforeBufferBuggy op maxSz partLen declLen chunkLen = .rejectTooBig) := by
  intro h
  have hbad := h .binary h02MaxMsgSize 0 h02DeclaredLen h02FirstChunkLen rfl (by decide) (by decide)
  exact WsHeaderVerdict.noConfusion hbad

end AiohttpCodeCert.BugInjection.Historical.H02
