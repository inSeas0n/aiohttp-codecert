import AiohttpCodeCert

-- Negative control H01: buggy WebSocketDataQueue without MSG_SIZE_OVERHEAD fails to pause on 5 empty frames.
theorem neg_01_buggy_ws_queue_pauses :
    (AiohttpCodeCert.Spec.WebSocket.wsQueueFeedAllBuggy 256 [0, 0, 0, 0, 0]).readingPaused = true := by
  decide
