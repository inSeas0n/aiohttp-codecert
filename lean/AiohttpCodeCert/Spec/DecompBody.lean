/-
  AiohttpCodeCert.Spec.DecompBody — Pillar III: Decompression, Multipart Base64 & Streams (H7-H9)
  Anchors in aio-libs/aiohttp v3.14.5 (f17c631bddcfd4ec712342db28f1d3381a3fec71):
    - H7 (CVE-2025-69223):  aiohttp/http_parser.py (DeflateBuffer.feed_data L1250-L1263),
                            aiohttp/compression_utils.py (ZLibDecompressor.decompress_sync L382)
    - H8 (CVE-2026-128127): aiohttp/multipart.py (BodyPartReader._align_base64_chunk L390-L417)
    - H9 (CVE-2026-54278):  aiohttp/streams.py (StreamReader._read_nowait L570-L580)
  Pure Init-only Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/

namespace AiohttpCodeCert.Spec.DecompBody

/-! ### H7: DeflateBuffer Bounded `max_length` Decompression (CVE-2025-69223) -/

/-- Exact `max_length` computed in `DeflateBuffer.feed_data` (`http_parser.py:L1250-L1253`). -/
def deflateEffectiveMaxLen (maxDecompressSize lowWater : Nat) : Nat :=
  Nat.max maxDecompressSize lowWater

/-- Single `DeflateBuffer.feed_data` decompression step passing `max_length` to
    `ZLibDecompressor.decompress_sync`, returning `(emittedBytes, dataAvailable)`. -/
def deflateFeedStep (maxDecompressSize lowWater expandedAvail : Nat) : Nat × Bool :=
  let cap := deflateEffectiveMaxLen maxDecompressSize lowWater
  let emitted := Nat.min expandedAvail cap
  let remaining := decide (cap < expandedAvail)
  (emitted, remaining)

/-- Buggy pre-CVE-2025-69223 `DeflateBuffer.feed_data` called `decompress_sync(chunk)`
    without `max_length`, expanding the entire compressed stream in one call. -/
def deflateFeedStepBuggy (maxDecompressSize lowWater expandedAvail : Nat) : Nat × Bool :=
  let _ := maxDecompressSize
  let _ := lowWater
  (expandedAvail, false)

/-! ### H8: Base64 Multipart Chunk Size Cap & Quartet Carry (CVE-2026-128127) -/

/-- Exact `_BASE64_CHARS` membership over ASCII bytes (`multipart.py:L65-L67`):
    `A-Z` (65..90), `a-z` (97..122), `0-9` (48..57), `+` (43), `/` (47), `=` (61). -/
def isBase64Byte (b : Nat) : Bool :=
  decide ((65 ≤ b ∧ b ≤ 90) ∨ (97 ≤ b ∧ b ≤ 122) ∨ (48 ≤ b ∧ b ≤ 57) ∨ b = 43 ∨ b = 47 ∨ b = 61)

def countBase64Bytes : List Nat → Nat
  | [] => 0
  | b :: bs => (if isBase64Byte b then 1 else 0) + countBase64Bytes bs

/-- Drop trailing bytes from the end until `rem` base64 alphabet bytes have been removed
    (exact pure-functional counterpart of the `while left:` walk-back in `multipart.py:L404-L409`). -/
def stripTrailingB64Rev : Nat → List Nat → List Nat × List Nat
  | 0, revBs => (revBs, [])
  | _, [] => ([], [])
  | rem + 1, b :: tl =>
    if isBase64Byte b then
      let (keptRev, dropped) := stripTrailingB64Rev rem tl
      (keptRev, dropped ++ [b])
    else
      let (keptRev, dropped) := stripTrailingB64Rev (rem + 1) tl
      (keptRev, dropped ++ [b])

structure AlignB64Result where
  outChunk : List Nat
  carry    : List Nat
  deriving DecidableEq, Repr

/-- Exact pure-Init model of `BodyPartReader._align_base64_chunk(chunk, size)` (`multipart.py:L390-L417`):
    1. When not `atEnd` and `chunk.length > size`, caps to `size` and carries overflow `chunk[size:]`.
    2. Computes `rem = countBase64Bytes capped % 4`.
    3. If `rem = 0` or `atEnd`, returns `(capped, overflow)`.
    4. Otherwise walks back over the trailing partial quartet; if `kept` is non-empty, returns
       `(kept, dropped ++ overflow)`, else returns `(capped, overflow)` to guarantee progress. -/
def alignBase64Chunk (chunk : List Nat) (size : Nat) (atEnd : Bool) : AlignB64Result :=
  let (capped, overflow) :=
    if !atEnd && decide (size < chunk.length) then
      (chunk.take size, chunk.drop size)
    else
      (chunk, [])
  let rem := countBase64Bytes capped % 4
  if decide (rem = 0) || atEnd then
    { outChunk := capped, carry := overflow }
  else
    let (keptRev, dropped) := stripTrailingB64Rev rem capped.reverse
    let kept := keptRev.reverse
    if kept.isEmpty then
      { outChunk := capped, carry := overflow }
    else
      { outChunk := kept, carry := dropped ++ overflow }

/-- Buggy pre-CVE-2026-128127 `read_chunk` looped over subsequent stream bytes until
    `countBase64Bytes % 4 == 0`, over-reading past `size` (e.g. across whitespace/non-base64 runs). -/
def alignBase64ChunkBuggy (chunk extraStream : List Nat) (size : Nat) : List Nat :=
  let _ := size
  if decide (countBase64Bytes chunk % 4 = 0) then
    chunk
  else
    chunk ++ extraStream

/-! ### H9: `StreamReader._read_nowait(-1)` Snapshot Against Re-entrant Refill (CVE-2026-54278) -/

/-- Models `StreamReader._read_nowait(-1)` when `initialChunks` chunks are buffered and each
    `_read_nowait_chunk(-1)` call triggers re-entrant `resume_reading()` refilling up to
    `refillChunks` new chunks (`streams.py:L574-L580`).
    Returns `(drainedChunks, remainingBufferedChunks)` where clean `v3.14.5` snapshots
    `count = len(self._buffer)` and pops strictly `initialChunks` chunks. -/
def streamReadNowaitDrain (initialChunks refillChunks : Nat) : Nat × Nat :=
  (initialChunks, if decide (0 < initialChunks) then refillChunks else 0)

/-- Buggy pre-CVE-2026-54278 `while self._buffer:` kept popping chunks refilled by re-entrant
    `resume_reading()`, draining `initialChunks + refillChunks` in a single `readany()` call. -/
def streamReadNowaitDrainBuggy (initialChunks refillChunks : Nat) : Nat × Nat :=
  if decide (0 < initialChunks) then
    (initialChunks + refillChunks, 0)
  else
    (0, 0)

end AiohttpCodeCert.Spec.DecompBody
