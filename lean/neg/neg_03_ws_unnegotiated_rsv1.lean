import AiohttpCodeCert

-- Negative control H03: buggy WebSocketReader defaulting compress=True accepts unnegotiated RSV1=1.
theorem neg_03_buggy_rsv1_rejected :
    AiohttpCodeCert.Spec.WebSocket.wsValidateRsvBitsBuggy false true false false = .protocolError := by
  decide
