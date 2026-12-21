/-
  EmitGoldenVectors.lean — Deterministic Lean 4.37.0 Golden Vector Emitter (144 Vectors: 12 x H01..H12)
  Evaluates every Tier-2 executable model in AiohttpCodeCert and writes `../artifacts/golden_vectors.json`
  with exact single-trailing-LF JSON formatting (or prints to stdout when invoked with `--stdout`).
-/

import AiohttpCodeCert

open AiohttpCodeCert.Spec.WebSocket
open AiohttpCodeCert.Spec.HttpParser
open AiohttpCodeCert.Spec.DecompBody
open AiohttpCodeCert.Spec.FormCookie

namespace EmitGoldenVectors

private def boolJson (b : Bool) : String :=
  if b then "true" else "false"

private def quoteStr (s : String) : String :=
  "\"" ++ s ++ "\""

private def joinComma (xs : List String) : String :=
  String.intercalate ", " xs

private def natListJson (xs : List Nat) : String :=
  "[" ++ joinComma (xs.map toString) ++ "]"

private def natListListJson (xss : List (List Nat)) : String :=
  "[" ++ joinComma (xss.map natListJson) ++ "]"

private def opcodeStr : WsOpcode → String
  | .continuation => "continuation"
  | .text         => "text"
  | .binary       => "binary"
  | .close        => "close"
  | .ping         => "ping"
  | .pong         => "pong"

private def pickleGlobalPair : PickleGlobal → String × String
  | .httpCookiesSimpleCookie => ("http.cookies", "SimpleCookie")
  | .httpCookiesMorsel       => ("http.cookies", "Morsel")
  | .collectionsDefaultdict  => ("collections", "defaultdict")
  | .builtinsTuple           => ("builtins", "tuple")
  | .builtinsSet             => ("builtins", "set")
  | .builtinsFrozenset       => ("builtins", "frozenset")
  | .builtinsDict            => ("builtins", "dict")
  | .builtinsChr             => ("builtins", "chr")
  | .collectionsOrderedDict  => ("collections", "OrderedDict")
  | .datetimeDatetime        => ("datetime", "datetime")
  | .pathlibPath             => ("pathlib", "Path")
  | .functoolsPartial        => ("functools", "partial")
  | .operatorAttrgetter      => ("operator", "attrgetter")
  | .osSystem                => ("os", "system")
  | .subprocessPopen         => ("subprocess", "Popen")
  | .otherDisallowed n       => ("disallowed", "g" ++ toString n)

private def pickleGlobalsJson (gs : List PickleGlobal) : String :=
  "[" ++ joinComma (gs.map fun g =>
    let (m, n) := pickleGlobalPair g
    "[" ++ quoteStr m ++ ", " ++ quoteStr n ++ "]") ++ "]"

private def mkVec (vid cveId category expectedAccept : String) (payloadFields : String) : String :=
  "    {\n" ++
  "      \"vector_id\": " ++ quoteStr vid ++ ",\n" ++
  "      \"cve_id\": " ++ quoteStr cveId ++ ",\n" ++
  "      \"category\": " ++ quoteStr category ++ ",\n" ++
  "      \"expected_accept\": " ++ expectedAccept ++ ",\n" ++
  "      " ++ payloadFields ++ "\n" ++
  "    }"

/-! ### H01 Vectors (12 rows: 6 unpaused + 6 paused via MSG_SIZE_OVERHEAD=128) -/
private def h01Vectors : List String :=
  let cases : List (String × Nat × List Nat) := [
    ("H01-01", 256, [0]),
    ("H01-02", 256, [0, 0, 0, 0]),
    ("H01-03", 256, [10, 20]),
    ("H01-04", 512, [0, 0, 0, 0, 0, 0, 0, 0]),
    ("H01-05", 128, [64]),
    ("H01-06", 256, [100, 100]),
    ("H01-07", 256, [0, 0, 0, 0, 0]),
    ("H01-08", 256, [1, 1, 1, 1]),
    ("H01-09", 128, [0, 0, 0]),
    ("H01-10", 512, [0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ("H01-11", 256, [300, 300]),
    ("H01-12", 64,  [0, 0])
  ]
  cases.map fun (vid, lim, szs) =>
    let st := wsQueueFeedAll lim szs
    let fields :=
      "\"limit\": " ++ toString lim ++ ", " ++
      "\"msg_sizes\": " ++ natListJson szs ++ ", " ++
      "\"expected_charged\": " ++ toString st.chargedBytes ++ ", " ++
      "\"expected_paused\": " ++ boolJson st.readingPaused
    mkVec vid "H01" "ws_queue_overhead" (boolJson (!st.readingPaused)) fields

/-! ### H02 Vectors (12 rows: 6 header accepted + 6 header rejected before buffering) -/
private def h02Vectors : List String :=
  let cases : List (String × WsOpcode × Nat × Nat × Nat × Nat) := [
    ("H02-01", .text,         256, 0,   10,  4),
    ("H02-02", .binary,       256, 0,   255, 8),
    ("H02-03", .continuation, 256, 100, 155, 8),
    ("H02-04", .text,         0,   0,   512, 8),
    ("H02-05", .ping,         64,  0,   64,  4),
    ("H02-06", .binary,       128, 32,  95,  4),
    ("H02-07", .text,         256, 0,   256, 4),
    ("H02-08", .binary,       256, 0,   512, 8),
    ("H02-09", .continuation, 256, 100, 156, 4),
    ("H02-10", .text,         128, 0,   1024, 16),
    ("H02-11", .binary,       64,  0,   64,  2),
    ("H02-12", .continuation, 128, 64,  64,  4)
  ]
  cases.map fun (vid, op, maxSz, partLen, declLen, chunkLen) =>
    let v := wsCheckHeaderBeforeBuffer op maxSz partLen declLen chunkLen
    let acc := wsHeaderAccepted v
    let buf := wsHeaderBufferedBytes v
    let fields :=
      "\"opcode\": " ++ quoteStr (opcodeStr op) ++ ", " ++
      "\"max_msg_size\": " ++ toString maxSz ++ ", " ++
      "\"partial_len\": " ++ toString partLen ++ ", " ++
      "\"declared_len\": " ++ toString declLen ++ ", " ++
      "\"first_chunk_len\": " ++ toString chunkLen ++ ", " ++
      "\"expected_buffered\": " ++ toString buf
    mkVec vid "H02" "ws_header_oversize" (boolJson acc) fields

/-! ### H03 Vectors (12 rows: 6 accept + 6 PROTOCOL_ERROR on unnegotiated RSV1 or RSV2/3) -/
private def h03Vectors : List String :=
  let cases : List (String × Bool × Bool × Bool × Bool) := [
    ("H03-01", false, false, false, false),
    ("H03-02", true,  false, false, false),
    ("H03-03", true,  true,  false, false),
    ("H03-04", false, false, false, false),
    ("H03-05", true,  true,  false, false),
    ("H03-06", true,  false, false, false),
    ("H03-07", false, true,  false, false),
    ("H03-08", false, true,  true,  false),
    ("H03-09", false, true,  false, true),
    ("H03-10", false, false, true,  false),
    ("H03-11", false, false, false, true),
    ("H03-12", true,  false, true,  true)
  ]
  cases.map fun (vid, comp, r1, r2, r3) =>
    let v := wsValidateRsvBits comp r1 r2 r3
    let acc := wsRsvAccepted v
    let fields :=
      "\"negotiated_compress\": " ++ boolJson comp ++ ", " ++
      "\"rsv1\": " ++ boolJson r1 ++ ", " ++
      "\"rsv2\": " ++ boolJson r2 ++ ", " ++
      "\"rsv3\": " ++ boolJson r3
    mkVec vid "H03" "ws_unnegotiated_rsv1" (boolJson acc) fields

/-! ### H04 Vectors (12 rows: 6 queue-full parser tail ownership + 6 normal/upgraded) -/
private def h04Vectors : List String :=
  -- (vid, maxQueue, numReqs, upgraded)
  -- Each minimal GET request `GET / HTTP/1.1\r\nHost: a\r\n\r\n` is 27 bytes.
  let reqBytes : Nat := 27
  let cases : List (String × Nat × Nat × Bool) := [
    ("H04-01", 2, 1, false),
    ("H04-02", 2, 2, false),
    ("H04-03", 4, 3, false),
    ("H04-04", 4, 4, false),
    ("H04-05", 8, 5, false),
    ("H04-06", 4, 1, true),
    ("H04-07", 2, 3, false),
    ("H04-08", 2, 5, false),
    ("H04-09", 4, 6, false),
    ("H04-10", 4, 8, false),
    ("H04-11", 1, 3, false),
    ("H04-12", 3, 7, false)
  ]
  cases.map fun (vid, maxQ, nReqs, upg) =>
    let bufLen := if upg then reqBytes + 16 else nReqs * reqBytes
    let consumed := if upg then reqBytes else (Nat.min maxQ nReqs) * reqBytes
    let qFull := !upg && decide (maxQ < nReqs)
    let out := parserPauseRemainder bufLen consumed qFull upg
    let fields :=
      "\"max_msg_queue_size\": " ++ toString maxQ ++ ", " ++
      "\"num_requests\": " ++ toString nReqs ++ ", " ++
      "\"upgraded\": " ++ boolJson upg ++ ", " ++
      "\"expected_parser_tail_len\": " ++ toString out.parserTailLen ++ ", " ++
      "\"expected_returned_tail_len\": " ++ toString out.returnedTailLen
    mkVec vid "H04" "http_tail_replay" (boolJson (!qFull)) fields

/-! ### H05 Vectors (12 rows: 6 below read_bufsize + 6 reaching/exceeding read_bufsize) -/
private def h05Vectors : List String :=
  let cases : List (String × Nat × List Nat) := [
    ("H05-01", 256, [64]),
    ("H05-02", 256, [100, 100]),
    ("H05-03", 256, [255]),
    ("H05-04", 512, [128, 128, 128]),
    ("H05-05", 1024, [512, 256]),
    ("H05-06", 128, [64, 63]),
    ("H05-07", 256, [256]),
    ("H05-08", 256, [128, 128]),
    ("H05-09", 256, [200, 100]),
    ("H05-10", 512, [256, 256, 64]),
    ("H05-11", 128, [64, 64]),
    ("H05-12", 64,  [32, 32, 32])
  ]
  cases.map fun (vid, bufSz, chunks) =>
    let st := upgradedTailFeedAll bufSz chunks
    let fields :=
      "\"read_bufsize\": " ++ toString bufSz ++ ", " ++
      "\"chunk_sizes\": " ++ natListJson chunks ++ ", " ++
      "\"expected_tail_len\": " ++ toString st.tailLen ++ ", " ++
      "\"expected_paused\": " ++ boolJson st.bufferPaused
    mkVec vid "H05" "upgraded_tail_pause" (boolJson (!st.bufferPaused)) fields

/-! ### H06 Vectors (12 rows: 6 below limit + 6 hitting/exceeding max_msg_queue_size) -/
private def h06Vectors : List String :=
  let cases : List (String × Nat × Nat) := [
    ("H06-01", 4,  1),
    ("H06-02", 4,  2),
    ("H06-03", 4,  3),
    ("H06-04", 8,  4),
    ("H06-05", 8,  7),
    ("H06-06", 32, 16),
    ("H06-07", 4,  4),
    ("H06-08", 4,  8),
    ("H06-09", 8,  8),
    ("H06-10", 8,  16),
    ("H06-11", 32, 32),
    ("H06-12", 32, 48)
  ]
  cases.map fun (vid, maxQ, nReqs) =>
    let st := pipelineFeedN maxQ nReqs
    let fields :=
      "\"max_msg_queue_size\": " ++ toString maxQ ++ ", " ++
      "\"num_pipelined\": " ++ toString nReqs ++ ", " ++
      "\"expected_in_flight\": " ++ toString st.inFlight ++ ", " ++
      "\"expected_stashed\": " ++ toString st.stashedMsgs ++ ", " ++
      "\"expected_paused\": " ++ boolJson st.bufferPaused
    mkVec vid "H06" "http_pipeline_queue_bound" (boolJson (!st.bufferPaused)) fields

/-! ### H07 Vectors (12 rows: 6 fits-in-cap + 6 bounded-truncation across gzip & deflate) -/
private def h07Vectors : List String :=
  let cases : List (String × String × Nat × Nat × Nat) := [
    ("H07-01", "gzip",    4096, 4096, 1024),
    ("H07-02", "gzip",    4096, 2048, 4096),
    ("H07-03", "gzip",    2048, 8192, 4096),
    ("H07-04", "deflate", 4096, 4096, 512),
    ("H07-05", "deflate", 4096, 2048, 4096),
    ("H07-06", "deflate", 2048, 8192, 8192),
    ("H07-07", "gzip",    4096, 4096, 65536),
    ("H07-08", "gzip",    2048, 2048, 32768),
    ("H07-09", "gzip",    4096, 8192, 131072),
    ("H07-10", "deflate", 4096, 4096, 65536),
    ("H07-11", "deflate", 2048, 2048, 32768),
    ("H07-12", "deflate", 4096, 8192, 131072)
  ]
  cases.map fun (vid, enc, maxDec, lowW, avail) =>
    let (emitted, more) := deflateFeedStep maxDec lowW avail
    let fields :=
      "\"encoding\": " ++ quoteStr enc ++ ", " ++
      "\"max_decompress_size\": " ++ toString maxDec ++ ", " ++
      "\"low_water\": " ++ toString lowW ++ ", " ++
      "\"expanded_avail\": " ++ toString avail ++ ", " ++
      "\"expected_emitted\": " ++ toString emitted ++ ", " ++
      "\"expected_data_available\": " ++ boolJson more
    mkVec vid "H07" "deflate_max_length" (boolJson (!more)) fields

/-! ### H08 Vectors (12 rows: 6 aligned/EOF + 6 carry/capped base64 chunks) -/
private def h08Vectors : List String :=
  -- ASCII: A=65 B=66 C=67 D=68 E=69 F=70 G=71 H=72 sp=32 cr=13 lf=10 eq=61
  let cases : List (String × List Nat × Nat × Bool) := [
    ("H08-01", [65, 66, 67, 68], 8, false),
    ("H08-02", [65, 66, 67, 68, 69, 70, 71, 72], 8, false),
    ("H08-03", [65, 66, 32, 67, 68], 8, false),
    ("H08-04", [65, 66, 67, 61], 4, false),
    ("H08-05", [65, 66, 67, 68, 69], 8, true),
    ("H08-06", [65, 32, 32, 32], 4, false),
    ("H08-07", [65, 66, 67, 68, 69], 8, false),
    ("H08-08", [65, 66, 67, 68, 69, 70], 8, false),
    ("H08-09", [65, 66, 67, 68, 69, 70, 71], 8, false),
    ("H08-10", [65, 66, 67, 68, 69, 70, 71, 72], 5, false),
    ("H08-11", [65, 66, 67, 68, 13, 10, 69, 70], 8, false),
    ("H08-12", [65, 66, 67, 68, 69, 70, 71, 72, 65, 66], 6, false)
  ]
  cases.map fun (vid, raw, sz, atEnd) =>
    let res := alignBase64Chunk raw sz atEnd
    let hasCarry := !res.carry.isEmpty
    let fields :=
      "\"raw_bytes\": " ++ natListJson raw ++ ", " ++
      "\"size\": " ++ toString sz ++ ", " ++
      "\"at_end\": " ++ boolJson atEnd ++ ", " ++
      "\"expected_out_bytes\": " ++ natListJson res.outChunk ++ ", " ++
      "\"expected_carry_bytes\": " ++ natListJson res.carry
    mkVec vid "H08" "multipart_base64_cap" (boolJson (!hasCarry)) fields

/-! ### H09 Vectors (12 rows: 6 no-refill + 6 re-entrant resume_reading refill) -/
private def h09Vectors : List String :=
  let cases : List (String × Nat × Nat) := [
    ("H09-01", 0, 0),
    ("H09-02", 1, 0),
    ("H09-03", 2, 0),
    ("H09-04", 4, 0),
    ("H09-05", 8, 0),
    ("H09-06", 0, 3),
    ("H09-07", 1, 1),
    ("H09-08", 1, 4),
    ("H09-09", 2, 2),
    ("H09-10", 2, 6),
    ("H09-11", 3, 5),
    ("H09-12", 4, 8)
  ]
  cases.map fun (vid, initC, refC) =>
    let (drained, rem) := streamReadNowaitDrain initC refC
    let fields :=
      "\"initial_chunks\": " ++ toString initC ++ ", " ++
      "\"refill_chunks\": " ++ toString refC ++ ", " ++
      "\"expected_drained_chunks\": " ++ toString drained ++ ", " ++
      "\"expected_remaining_chunks\": " ++ toString rem
    mkVec vid "H09" "stream_read_nowait_reentrant" (boolJson (Nat.beq rem 0)) fields

/-! ### H10 Vectors (12 rows: 6 accepted <= max_size + 6 rejected > max_size) -/
private def h10Vectors : List String :=
  let cases : List (String × Nat × List (List Nat)) := [
    ("H10-01", 2048, [[64]]),
    ("H10-02", 2048, [[64, 64]]),
    ("H10-03", 2048, [[100], [100]]),
    ("H10-04", 4096, [[128], [128], [128]]),
    ("H10-05", 0,    [[512], [512]]),
    ("H10-06", 2048, [[32], [32], [32], [32]]),
    ("H10-07", 256,  [[300]]),
    ("H10-08", 256,  [[150], [150]]),
    ("H10-09", 512,  [[200], [200], [200]]),
    ("H10-10", 512,  [[180, 180], [200]]),
    ("H10-11", 1024, [[400], [400], [400]]),
    ("H10-12", 384,  [[140], [140], [140]])
  ]
  cases.map fun (vid, maxSz, flds) =>
    let out := checkMultipartPostSize maxSz flds
    let acc := multipartPostAccepted out
    let fields :=
      "\"max_size\": " ++ toString maxSz ++ ", " ++
      "\"field_chunks\": " ++ natListListJson flds ++ ", " ++
      "\"expected_total_payload\": " ++ toString (sumNats flds.flatten)
    mkVec vid "H10" "multipart_post_max_size" (boolJson acc) fields

/-! ### H11 Vectors (12 rows: 6 valid + 6 ValueError across debugMode true & false `-O`) -/
private def h11Vectors : List String :=
  -- kind: "eof_crlf" | "field_name" | "eof_count"
  let cases : List (String × String × Bool × List Nat × Bool × Nat) := [
    ("H11-01", "eof_crlf",   true,  [13, 10], true,  0),
    ("H11-02", "eof_crlf",   false, [13, 10], true,  0),
    ("H11-03", "field_name", true,  [],       true,  0),
    ("H11-04", "field_name", false, [],       true,  0),
    ("H11-05", "eof_count",  true,  [],       true,  2),
    ("H11-06", "eof_count",  false, [],       true,  2),
    ("H11-07", "eof_crlf",   true,  [88, 88], true,  0),
    ("H11-08", "eof_crlf",   false, [88, 88], true,  0),
    ("H11-09", "field_name", true,  [],       false, 0),
    ("H11-10", "field_name", false, [],       false, 0),
    ("H11-11", "eof_count",  true,  [],       true,  3),
    ("H11-12", "eof_count",  false, [],       true,  3)
  ]
  cases.map fun (vid, kind, dbg, tailBs, hasName, eofCnt) =>
    let out :=
      if kind == "eof_crlf" then checkMultipartEofCrlf dbg tailBs
      else if kind == "field_name" then checkMultipartFieldName dbg hasName
      else checkMultipartEofCount dbg eofCnt
    let acc := match out with | .ok => true | .valueError => false
    let fields :=
      "\"check_kind\": " ++ quoteStr kind ++ ", " ++
      "\"debug_mode\": " ++ boolJson dbg ++ ", " ++
      "\"tail_bytes\": " ++ natListJson tailBs ++ ", " ++
      "\"has_name\": " ++ boolJson hasName ++ ", " ++
      "\"eof_count\": " ++ toString eofCnt
    mkVec vid "H11" "assert_to_valueerror" (boolJson acc) fields

/-! ### H12 Vectors (12 rows: 6 allowed cookie globals + 6 disallowed stdlib globals) -/
private def h12Vectors : List String :=
  let cases : List (String × List PickleGlobal) := [
    ("H12-01", [.httpCookiesSimpleCookie]),
    ("H12-02", [.httpCookiesSimpleCookie, .httpCookiesMorsel]),
    ("H12-03", [.collectionsDefaultdict, .httpCookiesSimpleCookie]),
    ("H12-04", [.builtinsDict, .builtinsTuple]),
    ("H12-05", [.builtinsSet, .builtinsFrozenset]),
    ("H12-06", [.collectionsDefaultdict, .httpCookiesSimpleCookie, .httpCookiesMorsel, .builtinsDict]),
    ("H12-07", [.builtinsChr]),
    ("H12-08", [.collectionsOrderedDict]),
    ("H12-09", [.datetimeDatetime]),
    ("H12-10", [.pathlibPath]),
    ("H12-11", [.functoolsPartial]),
    ("H12-12", [.httpCookiesSimpleCookie, .operatorAttrgetter])
  ]
  cases.map fun (vid, gs) =>
    let acc := restrictedUnpicklerAccepts gs
    let fields := "\"globals\": " ++ pickleGlobalsJson gs
    mkVec vid "H12" "cookiejar_unpickler" (boolJson acc) fields

def renderJson : String :=
  let allVecs : List String :=
    h01Vectors ++ h02Vectors ++ h03Vectors ++ h04Vectors ++
    h05Vectors ++ h06Vectors ++ h07Vectors ++ h08Vectors ++
    h09Vectors ++ h10Vectors ++ h11Vectors ++ h12Vectors
  "{\n" ++
  "  \"schema\": \"aiohttp_codecert_golden_vectors/v1\",\n" ++
  "  \"lean_toolchain\": \"leanprover/lean4:v4.37.0\",\n" ++
  "  \"upstream_target\": \"aio-libs/aiohttp@v3.14.5\",\n" ++
  "  \"upstream_commit\": \"f17c631bddcfd4ec712342db28f1d3381a3fec71\",\n" ++
  "  \"total_vectors\": " ++ toString allVecs.length ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" allVecs ++ "\n" ++
  "  ]\n" ++
  "}\n"

end EmitGoldenVectors

def main (args : List String) : IO Unit := do
  let json := EmitGoldenVectors.renderJson
  if args.contains "--stdout" then
    IO.print json
  else
    let outPath : System.FilePath := "../artifacts/golden_vectors.json"
    IO.FS.writeFile outPath json
    IO.println s!"Wrote 144 Lean-emitted golden vectors to {outPath}"
