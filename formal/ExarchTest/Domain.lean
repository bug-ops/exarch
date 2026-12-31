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
#guard unmodeled keep "[{\"name\":\"a\\u0000b\",\"kind\":\"file\",\"content\":\"x\"}]" == some true
#guard unmodeled keep "[{\"name\":\"a\",\"kind\":\"symlink\",\"target\":\"b\\u0000\"}]" == some true

/-- One file entry named `a/a/…` with `depth` components. -/
def deepFile (depth : Nat) : String :=
  "[{\"name\":\"" ++ String.intercalate "/" (List.replicate depth "a") ++
  "\",\"kind\":\"file\",\"content\":\"x\"}]"

#guard unmodeled keep (deepFile 33) == some true
#guard unmodeled keep (deepFile 32) == some false

/-- One `kind` link entry `l` whose target is `prelude` and then `depth` components, after a
traversal entry that ends the run before it reaches the link. -/
def deepLink (kind prelude : String) (depth : Nat) : String :=
  "[{\"name\":\"../x\",\"kind\":\"file\",\"content\":\"x\"}," ++
  "{\"name\":\"l\",\"kind\":\"" ++ kind ++ "\",\"target\":\"" ++
  prelude ++ String.intercalate "/" (List.replicate depth "a") ++ "\"}]"

/-- `count` times `..`, ahead of the components of a target. -/
def climb (count : Nat) : String := String.join (List.replicate count "../")

-- A link target of either kind holds at most `max_path_depth` names and as many `..`, counted
-- separately.
#guard unmodeled keep (deepLink "symlink" "" 33) == some true
#guard unmodeled keep (deepLink "symlink" "" 32) == some false
#guard unmodeled keep (deepLink "symlink" "../" 32) == some false
#guard unmodeled keep (deepLink "hardlink" "" 33) == some true
#guard unmodeled keep (deepLink "hardlink" "" 32) == some false
#guard unmodeled keep (deepLink "symlink" (climb 32) 32) == some false
#guard unmodeled keep (deepLink "symlink" (climb 33) 1) == some true
#guard unmodeled keep (deepLink "hardlink" (climb 33) 1) == some true

-- Inside the domain: a plain file, a `..` name, and a landing that a strip empties.
#guard unmodeled keep "[{\"name\":\"a\",\"kind\":\"file\",\"content\":\"x\"}]" == some false
#guard unmodeled keep "[{\"name\":\"../a\",\"kind\":\"file\",\"content\":\"x\"}]" == some false
#guard unmodeled "{\"mode\":\"strip\",\"count\":1}"
  "[{\"name\":\"a\",\"kind\":\"file\",\"content\":\"x\"}]" == some false

end ExarchTest.Domain
