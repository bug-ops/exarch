import Exarch.Wire.Run

/-!
# The domain of the `run` operation

Inputs the model does not cover are answered `unmodeled`, not judged (spec 032 FR-007, #1576).
-/

namespace ExarchTest.Domain

open Lean

/-- A request with the default policies and one `run` entry list. -/
def request (rewrite entries : String) : String :=
  "{\"config\":{\"existing\":\"refuse\",\"repeats\":\"keep_first\",\"rewrite\":" ++ rewrite ++
  ",\"include\":[],\"exclude\":[]},\"existing_tree\":[],\"entries\":" ++ entries ++ "}"

/-- The answer to `text`: `some true` for `unmodeled`, `some false` for a verdict. -/
def unmodeled (rewrite entries : String) : Option Bool :=
  match Json.parse (request rewrite entries) with
  | .error _ => none
  | .ok j =>
    match Exarch.Wire.runOp j with
    | .error (.unmodeled _) => some true
    | .ok _ => some false
    | .error _ => none

/-- The rewrite that keeps names. -/
def keep : String := "{\"mode\":\"keep\"}"

#guard unmodeled keep "[{\"name\":\"a\",\"kind\":\"symlink\",\"target\":\"/etc\"}]" == some true
#guard unmodeled keep "[{\"name\":\"a\",\"kind\":\"symlink\",\"target\":\"\"}]" == some true
#guard unmodeled keep "[{\"name\":\"/a\",\"kind\":\"file\",\"content\":\"x\"}]" == some true
#guard unmodeled keep "[{\"name\":\".\",\"kind\":\"file\",\"content\":\"x\"}]" == some true

-- Inside the domain: a plain file, a `..` name, and a landing that a strip empties.
#guard unmodeled keep "[{\"name\":\"a\",\"kind\":\"file\",\"content\":\"x\"}]" == some false
#guard unmodeled keep "[{\"name\":\"../a\",\"kind\":\"file\",\"content\":\"x\"}]" == some false
#guard unmodeled "{\"mode\":\"strip\",\"count\":1}"
  "[{\"name\":\"a\",\"kind\":\"file\",\"content\":\"x\"}]" == some false

end ExarchTest.Domain
