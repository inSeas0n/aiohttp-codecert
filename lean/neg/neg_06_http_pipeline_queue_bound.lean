import AiohttpCodeCert

-- Negative control H06: buggy pipelined parser emits all 8 messages beyond max_msg_queue_size=4.
theorem neg_06_buggy_pipeline_bounded :
    (AiohttpCodeCert.Spec.HttpParser.pipelineFeedNBuggy 4 8).inFlight ≤ 4 := by
  decide
