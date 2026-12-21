import Lean.Data.Json

/-!
# Strict request decoding

Every decoder returns `Except String`; a missing, extra or ill-typed field is an error, never
a default (spec 032 FR-007).
-/

namespace Exarch.Wire

open Lean

/-- Why an operation gave no answer. -/
inductive Failure where
  /-- The request is not well-formed. -/
  | malformed (detail : String)
  /-- The model gives no answer for the case (spec 032 FR-005). -/
  | unmodeled (detail : String)

/-- Requires an object with exactly the named fields and returns it. -/
def exactObject (j : Json) (fields : List String) : Except String Json := do
  let node ← j.getObj?
  let keys := node.toList.map (·.1)
  let sortedKeys := (keys.toArray.qsort (· < ·)).toList
  let sortedWanted := (fields.toArray.qsort (· < ·)).toList
  if sortedKeys == sortedWanted then .ok j
  else .error s!"expected exactly the fields {fields}, got {keys}"

/-- The value of a field of an object. -/
def field (j : Json) (name : String) : Except String Json := j.getObjVal? name

/-- A JSON array as a list. -/
def list (j : Json) : Except String (List Json) := (·.toList) <$> j.getArr?

/-- A byte: a natural number up to 255. -/
def byte (j : Json) : Except String UInt8 := do
  let n ← j.getNat?
  if n < 256 then .ok (UInt8.ofNat n) else .error s!"byte out of range: {n}"

/-- A byte array. -/
def bytes (j : Json) : Except String (List UInt8) := do
  (← list j).mapM byte

/-- A list of byte arrays. -/
def byteLists (j : Json) : Except String (List (List UInt8)) := do
  (← list j).mapM bytes

/-- Valid UTF-8 bytes as characters. -/
def utf8Chars (b : List UInt8) : Except String (List Char) :=
  match String.fromUTF8? (ByteArray.mk b.toArray) with
  | some s => .ok s.toList
  | none => .error "invalid UTF-8"

/-- Encodes bytes as a JSON array of numbers. -/
def bytesJson (b : List UInt8) : Json := Json.arr (b.map (fun x => toJson x.toNat)).toArray

/-- The UTF-8 bytes of characters. -/
def charBytes (cs : List Char) : List UInt8 := (String.ofList cs).toUTF8.toList

/-- A decoding error as a failure. -/
def decoded {α : Type} (r : Except String α) : Except Failure α := r.mapError .malformed

/-- A string. -/
def str (j : Json) : Except String String := j.getStr?

end Exarch.Wire
