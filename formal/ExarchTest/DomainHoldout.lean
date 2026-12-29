import Exarch.Wire.Run

/-!
# The domain of the `run` operation

Inputs the model does not cover are answered `unmodeled`, not judged (spec 032 FR-007, #1576).
-/

namespace ExarchTest.DomainHoldout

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

#guard unmodeled keep
  "[{\"name\":\"f\",\"kind\":\"file\",\"content\":\"x\"},{\"name\":\"h\",\"kind\":\"hardlink\",\"target\":\"/f\"}]"
  == some true
#guard unmodeled keep "[{\"name\":\".git/x\",\"kind\":\"file\",\"content\":\"x\"}]" == some true

end ExarchTest.DomainHoldout
