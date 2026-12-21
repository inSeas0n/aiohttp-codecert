import AiohttpCodeCert

-- Negative control H02: buggy WebSocketReader buffers partial payload instead of rejecting at header parse.
theorem neg_02_buggy_ws_header_rejects :
    AiohttpCodeCert.Spec.WebSocket.wsCheckHeaderBeforeBufferBuggy .binary 256 0 512 16 = .rejectTooBig := by
  decide
