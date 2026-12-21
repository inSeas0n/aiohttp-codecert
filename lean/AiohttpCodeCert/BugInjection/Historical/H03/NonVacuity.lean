import AiohttpCodeCert.Spec.WebSocket
import AiohttpCodeCert.BugInjection.Historical.H03.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H03

open AiohttpCodeCert.Spec.WebSocket

theorem h03_clean_witness_nonvacuous :
    wsValidateRsvBits h03NegotiatedCompress h03Rsv1 false false = .protocolError ∧
    wsValidateRsvBits true h03Rsv1 false false = .acceptFrame :=
  ⟨rfl, rfl⟩

end AiohttpCodeCert.BugInjection.Historical.H03
