/-
  AiohttpCodeCert.Spec.FormCookie — Pillar IV: Multipart Post Size, `-O` Asserts & CookieJar Pickle (H10-H12)
  Anchors in aio-libs/aiohttp v3.14.5 (f17c631bddcfd4ec712342db28f1d3381a3fec71):
    - H10 (CVE-2026-34517 + CVE-2025-69228): aiohttp/web_request.py (BaseRequest.post L816, L877)
    - H11 (CVE-2025-69227): aiohttp/multipart.py (L387, L447) & aiohttp/web_request.py (L825)
    - H12 (CVE-2026-34993): aiohttp/cookiejar.py (_RestrictedCookieUnpickler L68-L105, CookieJar.load L276)
  Pure Init-only Lean 4.37.0 (zero Mathlib, zero Classical.choice, zero Quot.sound).
-/

import Vendor.ConstellationCoreSingle

namespace AiohttpCodeCert.Spec.FormCookie

open ConstellationCore.ByteSec

/-! ### H10: Cumulative `BaseRequest.post` `client_max_size` Enforcement (CVE-2026-34517 + CVE-2025-69228) -/

inductive MultipartSizeOutcome where
  | accepted (totalBytes : Nat)
  | entityTooLarge (limit : Nat)
  deriving DecidableEq, Repr

/-- Exact cumulative check over all multipart form field chunk sizes (`web_request.py:L816, L877`):
    raises `HTTPRequestEntityTooLarge` as soon as `0 < maxSize < cumulativeTotalBytes`. -/
def checkMultipartChunksAux (maxSize acc : Nat) : List Nat → MultipartSizeOutcome
  | [] =>
    if decide (0 < maxSize) && decide (maxSize < acc) then
      .entityTooLarge maxSize
    else
      .accepted acc
  | c :: cs =>
    let nextAcc := acc + c
    if decide (0 < maxSize) && decide (maxSize < nextAcc) then
      .entityTooLarge maxSize
    else
      checkMultipartChunksAux maxSize nextAcc cs

def checkMultipartPostSize (maxSize : Nat) (fieldChunkLists : List (List Nat)) : MultipartSizeOutcome :=
  checkMultipartChunksAux maxSize 0 fieldChunkLists.flatten

def multipartPostAccepted : MultipartSizeOutcome → Bool
  | .accepted _       => true
  | .entityTooLarge _ => false

def multipartPostTotal : MultipartSizeOutcome → Nat
  | .accepted n       => n
  | .entityTooLarge _ => 0

def sumNats : List Nat → Nat
  | []      => 0
  | x :: xs => x + sumNats xs

/-- Buggy pre-CVE-2025-69228 / CVE-2026-34517 `post()` checked only each field individually
    (resetting `size = 0` per field), accepting multi-field forms whose cumulative sum exceeds `maxSize`. -/
def checkMultipartPostSizeBuggy (maxSize : Nat) (fieldChunkLists : List (List Nat)) : MultipartSizeOutcome :=
  let anySingleExceeds := fieldChunkLists.any (fun chunks => decide (0 < maxSize) && decide (maxSize < sumNats chunks))
  if anySingleExceeds then
    .entityTooLarge maxSize
  else
    .accepted (sumNats fieldChunkLists.flatten)

/-! ### H11: Security Validations Enforced Under `python -O` (`__debug__ = False`, CVE-2025-69227) -/

inductive GuardOutcome where
  | ok
  | valueError
  deriving DecidableEq, Repr

/-- Checks exact CRLF terminator `[13, 10]` using `ConstellationCore.ByteSec.isCrLf` (`13` and `10`). -/
def isExactCrLf (bs : List Nat) : Bool :=
  match bs with
  | [] => false
  | a :: rest =>
    match rest with
    | [] => false
    | b :: tail =>
      match tail with
      | [] => decide (a = 13) && decide (b = 10) && isCrLf a && isCrLf b
      | _ :: _ => false

/-- Explicit `if ...: raise ValueError(...)` guards from `multipart.py:L386-L387, L446-L447`
    and `web_request.py:L824-L825`: completely independent of `debugMode` (`__debug__`). -/
def checkMultipartEofCrlf (debugMode : Bool) (tailBytes : List Nat) : GuardOutcome :=
  let _ := debugMode
  if isExactCrLf tailBytes then .ok else .valueError

def checkMultipartFieldName (debugMode : Bool) (hasName : Bool) : GuardOutcome :=
  let _ := debugMode
  if hasName then .ok else .valueError

def checkMultipartEofCount (debugMode : Bool) (eofCount : Nat) : GuardOutcome :=
  let _ := debugMode
  if decide (eofCount ≤ 2) then .ok else .valueError

/-- Buggy pre-CVE-2025-69227 `assert` checks: bypassed silently whenever `debugMode = false` (`python -O`). -/
def checkMultipartEofCrlfBuggy (debugMode : Bool) (tailBytes : List Nat) : GuardOutcome :=
  if !debugMode then .ok
  else if isExactCrLf tailBytes then .ok else .valueError

def checkMultipartFieldNameBuggy (debugMode : Bool) (hasName : Bool) : GuardOutcome :=
  if !debugMode then .ok
  else if hasName then .ok else .valueError

/-! ### H12: `_RestrictedCookieUnpickler` Strict Allowlist (CVE-2026-34993) -/

/-- Finite encoding of `(module, qualname)` global references encountered during legacy pickle load.
    Exactly the 7 constructors in `_RestrictedCookieUnpickler._ALLOWED_CLASSES` (`cookiejar.py:L83-L96`)
    are permitted; every other callable/class is rejected with `pickle.UnpicklingError`. -/
inductive PickleGlobal where
  | httpCookiesSimpleCookie
  | httpCookiesMorsel
  | collectionsDefaultdict
  | builtinsTuple
  | builtinsSet
  | builtinsFrozenset
  | builtinsDict
  | builtinsChr
  | collectionsOrderedDict
  | datetimeDatetime
  | pathlibPath
  | functoolsPartial
  | operatorAttrgetter
  | osSystem
  | subprocessPopen
  | otherDisallowed (tag : Nat)
  deriving DecidableEq, Repr

def isAllowedCookiePickleGlobal : PickleGlobal → Bool
  | .httpCookiesSimpleCookie => true
  | .httpCookiesMorsel       => true
  | .collectionsDefaultdict  => true
  | .builtinsTuple           => true
  | .builtinsSet             => true
  | .builtinsFrozenset       => true
  | .builtinsDict            => true
  | .builtinsChr             => false
  | .collectionsOrderedDict  => false
  | .datetimeDatetime        => false
  | .pathlibPath             => false
  | .functoolsPartial        => false
  | .operatorAttrgetter      => false
  | .osSystem                => false
  | .subprocessPopen         => false
  | .otherDisallowed _       => false

/-- `_RestrictedCookieUnpickler.find_class` accepts a legacy pickle stream iff every referenced
    global belongs to `_ALLOWED_CLASSES`. -/
def restrictedUnpicklerAccepts : List PickleGlobal → Bool
  | []      => true
  | g :: gs => isAllowedCookiePickleGlobal g && restrictedUnpicklerAccepts gs

/-- Buggy pre-CVE-2026-34993 `pickle.load(f)` accepted arbitrary Python globals. -/
def unrestrictedUnpicklerAccepts (_globals : List PickleGlobal) : Bool :=
  true

end AiohttpCodeCert.Spec.FormCookie
