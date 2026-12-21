import Exarch.Model.Pattern
import Exarch.Wire.Json

/-!
# Wire format of the `pattern` and `select` operations (spec 032 plan section 4)
-/

namespace Exarch.Wire

open Lean Exarch.Pattern

/-- Refusal tokens as a JSON array. -/
def reasonsJson (r : RefusalSet) : Json := toJson (r.reasons.map Refusal.token)

/-- The `pattern` operation: refusals, or canonical display and one match flag per path. -/
def patternOp (input : Json) : Except String Json := do
  let o ← exactObject input ["text", "paths"]
  let text ← utf8Chars (← bytes (← field o "text"))
  let paths ← byteLists (← field o "paths")
  match parse text with
  | .error r => .ok (Json.mkObj [("refusals", reasonsJson r)])
  | .ok s =>
    .ok (Json.mkObj [("display", bytesJson (charBytes (display s))),
      ("matches", toJson (paths.map (matchesPath s)))])

/-- One refused pattern of a list. -/
def refusedJson (list : String) (index : Nat) (r : RefusalSet) : Json :=
  Json.mkObj [("list", toJson list), ("index", toJson index), ("reasons", reasonsJson r)]

/-- Parses a list of patterns, collecting every refusal with its position. -/
def parseList (list : String) (texts : List (List Char)) :
    List Shape × List Json :=
  let results := texts.map parse
  (results.filterMap (fun r => match r with | .ok s => some s | .error _ => none),
    (results.zipIdx.filterMap (fun (r, i) => match r with
      | .error e => some (refusedJson list i e)
      | .ok _ => none)))

/-- The `select` operation: refused patterns, or one selected flag per path. -/
def selectOp (input : Json) : Except String Json := do
  let o ← exactObject input ["include", "exclude", "paths"]
  let inc ← (← byteLists (← field o "include")).mapM utf8Chars
  let exc ← (← byteLists (← field o "exclude")).mapM utf8Chars
  let paths ← byteLists (← field o "paths")
  let (incShapes, incRefused) := parseList "include" inc
  let (excShapes, excRefused) := parseList "exclude" exc
  match incRefused ++ excRefused with
  | [] => .ok (Json.mkObj [("selected", toJson (paths.map (selects incShapes excShapes)))])
  | refused => .ok (Json.mkObj [("refused", Json.arr refused.toArray)])

end Exarch.Wire
