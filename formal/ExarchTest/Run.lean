import Exarch.Model.Run

/-!
# Regression guards for the run model

`#guard` checks of the hardlink pass. Shapes that need link resolution, which `run` answers
`linkInPath`, are out of the oracle's reach and call the passes directly; the others fix rows the
oracle's generator seldom draws. This library lives outside `Exarch/`, so editing it does not
change the hashed model.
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

/-- `Skip` with one component stripped. -/
def strip1 : Config := cfgOf .skip (.strip 1 (by decide))

/-- The run succeeded and the hardlink at `h` holds the file `c`. -/
def linked (c : String) : Except Fail St → Bool
  | .ok s => holdsFile s ["h"] c
  | .error _ => false

/-- `Skip` with one component stripped, `excluded` left out. -/
def strip1Without (excluded : String) : Config :=
  match Exarch.Pattern.parse excluded.toList with
  | .ok shape => { strip1 with excludes := [shape] }
  | .error _ => strip1

-- A left-out entry of any kind makes its landing not extracted, not absent (022 FR-032).
#guard refusedAt .hardlinkTargetNotExtracted 2
  (run (strip1Without "a/d/h1") []
    [⟨"x/f", .file "F"⟩, ⟨"a/d/h1", .hardlink "x/f"⟩, ⟨"b/h2", .hardlink "b/d/h1"⟩])
#guard refusedAt .hardlinkTargetNotExtracted 1
  (run (strip1Without "a/d") [] [⟨"a/d/", .dir⟩, ⟨"b/h", .hardlink "b/d"⟩])
#guard refusedAt .hardlinkTargetNotExtracted 1
  (run (strip1Without "a/l") [] [⟨"a/l", .symlink "y"⟩, ⟨"b/h", .hardlink "b/l"⟩])

-- #1527 A: a directory the archive implies, already in the destination (022 FR-032).
#guard refusedAt .hardlinkTargetDirectory 0
  (run strip1 [⟨["a"], .dir .named, false⟩, ⟨["a", "b"], .file "B", false⟩]
    [⟨"a/a", .hardlink "a/a"⟩, ⟨"a/a/a", .file "F"⟩])

-- #1527 B: the implied directory wins over the file entry skipped for it.
#guard refusedAt .hardlinkTargetDirectory 1
  (run strip1 [⟨["c"], .dir .named, false⟩]
    [⟨"a/c", .file "F"⟩, ⟨"a/c/a", .hardlink "a/c"⟩])

-- #1527 C: a directory entry does not collide with a file entry.
#guard refusedAt .hardlinkTargetDirectory 0
  (run strip1 [] [⟨"a/a", .hardlink "a/a"⟩, ⟨"a/a/", .dir⟩, ⟨"a/a", .file "F"⟩])

-- Two file entries stay ambiguous below a directory entry (022 FR-043).
#guard refusedAt .hardlinkTargetAmbiguous 3
  (run strip1 [] [⟨"a/x/", .dir⟩, ⟨"b/x", .file "B"⟩, ⟨"c/x", .file "C"⟩, ⟨"d/h", .hardlink "b/x"⟩])

-- A hardlink entry collides with a file entry, whichever hardlink comes first (022 FR-032).
#guard refusedAt .hardlinkTargetAmbiguous 3
  (run strip1 [] [⟨"a/x", .file "X"⟩, ⟨"a/g", .file "G"⟩, ⟨"b/x", .hardlink "a/g"⟩,
    ⟨"c/h", .hardlink "b/x"⟩])
#guard refusedAt .hardlinkTargetAmbiguous 2
  (run strip1 [] [⟨"a/x", .file "X"⟩, ⟨"a/g", .file "G"⟩, ⟨"c/h", .hardlink "b/x"⟩,
    ⟨"b/x", .hardlink "a/g"⟩])

-- Two hardlink entries collide.
#guard refusedAt .hardlinkTargetAmbiguous 4
  (run strip1 [] [⟨"a/f", .file "F"⟩, ⟨"a/g", .file "G"⟩, ⟨"a/x", .hardlink "a/f"⟩,
    ⟨"b/x", .hardlink "a/g"⟩, ⟨"c/h", .hardlink "b/x"⟩])

-- A hardlink that lands on its own target does not collide with it.
#guard linked "X"
  (run strip1 [] [⟨"a/x", .file "X"⟩, ⟨"b/x", .hardlink "a/x"⟩, ⟨"c/h", .hardlink "b/x"⟩])

-- A symlink entry and a file entry collide in either order, whichever of them the hardlink names.
#guard refusedAt .hardlinkTargetAmbiguous 2
  (passes strip1 [] [⟨"a/x", .file "X"⟩, ⟨"b/x", .symlink "y"⟩, ⟨"c/h", .hardlink "a/x"⟩])
#guard refusedAt .hardlinkTargetAmbiguous 2
  (passes strip1 [] [⟨"a/x", .symlink "y"⟩, ⟨"b/x", .file "X"⟩, ⟨"c/h", .hardlink "b/x"⟩])

-- Symlink entries collide only when their targets differ.
#guard colliders strip1 [⟨"a/x", .symlink "y"⟩, ⟨"b/x", .symlink "z"⟩] ["x"] == 2
#guard colliders strip1 [⟨"a/x", .symlink "y"⟩, ⟨"b/x", .symlink "y"⟩] ["x"] == 1

-- A hardlink may sit on its own target through a symlink entry: left to link resolution.
#guard match run strip1 [] [⟨"p/s", .symlink "."⟩, ⟨"p/x", .file "X"⟩, ⟨"p/h", .hardlink "p/x"⟩,
    ⟨"p/x", .hardlink "p/s/x"⟩] with
  | .error ⟨.unmodeled .linkInPath, _, _, _, _⟩ => true
  | _ => false

-- #1533: the same through a symlink of the destination.
#guard match run strip1 [⟨["s"], .symlink ".", false⟩]
    [⟨"p/x", .file "X"⟩, ⟨"p/h", .hardlink "p/x"⟩, ⟨"p/x", .hardlink "p/s/x"⟩] with
  | .error ⟨.unmodeled .linkInPath, _, _, _, _⟩ => true
  | _ => false

-- Without a rewrite a repeated name is a duplicate, not a collision.
#guard linked "X"
  (passes (cfgOf .skip .keep) []
    [⟨"x", .file "X"⟩, ⟨"x", .symlink "y"⟩, ⟨"h", .hardlink "x"⟩])

end ExarchTest.Run
