import Exarch.Model.Run

/-!
# Regression guards for the run model

`#guard` checks of the hardlink pass that the oracle cannot reach: the shapes below need link
resolution, which `run` answers `linkInPath`, so the passes are called directly. This library
lives outside `Exarch/`, so editing it does not change the hashed model.
-/

namespace ExarchTest.Run

open Exarch.Run

/-- A configuration with the default policies and the given existing-file mode and rewrite. -/
def cfgOf (existing : Existing) (rewrite : Rewrite) : Config :=
  { existing, repeats := .keepFirst, rewrite, includes := [], excludes := [] }

/-- Both passes on `es` over the destination `pre`, without the link-resolution check of `run`. -/
def passes (cfg : Config) (pre : List Slot) (es : List Entry) : Except Fail St := do
  let s ← pass1 cfg 0 es { tree := pre }
  pass2 cfg es s.pending s

/-- The run refused with `cls` at entry `i`. -/
def refusedAt (cls : ErrClass) (i : Nat) : Except Fail St → Bool
  | .error ⟨.refused c, some j, _, _, _⟩ => c == cls && j == i
  | _ => false

/-- The destination holds the file `c` at `q`. -/
def holdsFile (s : St) (q : Path) (c : String) : Bool :=
  match lookup s.tree q with
  | some ⟨_, .file d, _⟩ => d == c
  | _ => false

-- A file entry is the only carrier of a hardlink target: a symlink over a pre-existing file does
-- not make the file a claimant (022 FR-032).
#guard refusedAt .hardlinkTargetAbsent 1
  (passes (cfgOf .skip .keep) [⟨["c"], .file "C", false⟩]
    [⟨"c", .symlink "x"⟩, ⟨"a", .hardlink "c"⟩])

-- Control through `run`: a file entry skipped over an existing directory stays a carrier that was
-- not extracted (022 FR-032).
#guard refusedAt .hardlinkTargetNotExtracted 1
  (run (cfgOf .skip .keep) [⟨["c"], .dir .named, false⟩]
    [⟨"c", .file "F"⟩, ⟨"a", .hardlink "c"⟩])

-- A symlink landing on the same path as the only file carrier does not make the target ambiguous
-- under a strip.
#guard match passes (cfgOf .skip (.strip 1 (by decide))) []
    [⟨"a/x", .file "X"⟩, ⟨"b/x", .symlink "y"⟩, ⟨"c/h", .hardlink "d/x"⟩] with
  | .ok s => holdsFile s ["h"] "X" && holdsFile s ["x"] "X" && s.duplicate == 1
  | .error _ => false

end ExarchTest.Run
