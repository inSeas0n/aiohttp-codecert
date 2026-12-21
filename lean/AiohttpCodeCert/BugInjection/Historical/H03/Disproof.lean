import AiohttpCodeCert.Spec.WebSocket
import AiohttpCodeCert.BugInjection.Historical.H03.Witness

namespace AiohttpCodeCert.BugInjection.Historical.H03

open AiohttpCodeCert.Spec.WebSocket

theorem h03_buggy_accepts_unnegotiated_rsv1 :
    ¬ (∀ (rsv2 rsv3 : Bool),
        wsValidateRsvBitsBuggy h03NegotiatedCompress h03Rsv1 rsv2 rsv3 = .protocolError) := by
  intro h
  have hbad := h false false
  exact WsRsvVerdict.noConfusion hbad

end AiohttpCodeCert.BugInjection.Historical.H03
