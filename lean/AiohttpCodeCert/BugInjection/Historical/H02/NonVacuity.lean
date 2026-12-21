import AiohttpCodeCert.Spec.WebSocket
import AiohttpCodeCert.BugInjection.Historical.H02.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H02

open AiohttpCodeCert.Spec.WebSocket

theorem h02_clean_witness_nonvacuous :
    wsCheckHeaderBeforeBuffer .binary h02MaxMsgSize 0 h02DeclaredLen h02FirstChunkLen = .rejectTooBig ∧
    wsCheckHeaderBeforeBuffer .binary h02MaxMsgSize 0 64 h02FirstChunkLen = .acceptHeader 16 :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H02
