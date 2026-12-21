import Exarch.Model.Pattern

/-!
# Statements about entry patterns (spec 023)

Level L1 statements: each is a `Prop` over the model in `Exarch.Model.Pattern`, with a witness
that its premises can hold. Proofs are in `Exarch.Proofs.Pattern`.
-/

namespace Exarch.Spec

open Exarch.Pattern

/-- 023 FR-013, the round-trip clause only: "`Display` SHALL derive from `Shape` and
round-trip: `parse(display(p)) == p`".

Left out: the printed form of each shape and the clause that the leading-`!` and padding
checks run on the canonical segments. Texts are `List Char`, as in the model's `parse`. -/
def displayRoundTrip : Prop :=
  ∀ (raw : List Char) (s : Shape), parse raw = .ok s → parse (display s) = .ok s

/-- A pattern whose parse is accepted and whose display is not a trivial text: an anchored
pattern of two segments with a glob. -/
theorem displayRoundTrip_witness :
    (∃ s, parse "src/*.rs".toList = .ok s) ∧ (∃ s, parse "**/x".toList = .ok s) :=
  ⟨⟨_, rfl⟩, ⟨_, rfl⟩⟩

/-- The slash-free run of `p` between positions `i` and `j`: a component when `i` and `j` sit
on separators or ends. -/
abbrev compAt (p : List UInt8) (i j : Nat) : List UInt8 := (p.drop i).take (j - i)

/-- Positions `i ≤ j` delimit a maximal slash-free run of the byte path `p` (a component,
possibly empty). Written over bytes, independent of the model's `splitBytes`. -/
abbrev IsCompAt (p : List UInt8) (i j : Nat) : Prop :=
  i ≤ j ∧ j ≤ p.length ∧ (i = 0 ∨ p[i - 1]? = some 47) ∧ (j = p.length ∨ p[j]? = some 47) ∧
    47 ∉ compAt p i j

/-- The path starts with a separator. -/
abbrev RootedPath (p : List UInt8) : Prop := p.head? = some 47

/-- Some component of the path is `..`. -/
abbrev HasDotDotComponent (p : List UInt8) : Prop :=
  ∃ i ∈ List.range (p.length + 1), ∃ j ∈ List.range (p.length + 1),
    IsCompAt p i j ∧ compAt p i j = [46, 46]

/-- Every component of the path is empty or `.`, so it has no `Normal` component. -/
abbrev NoNormalComponent (p : List UInt8) : Prop :=
  ∀ i ∈ List.range (p.length + 1), ∀ j ∈ List.range (p.length + 1),
    IsCompAt p i j → compAt p i j = [] ∨ compAt p i j = [46]

/-- 023 FR-021, the never-match clause only: "A path with no normal component, or with a root,
prefix or `..` component, SHALL never match".

Left out: the normalized-form matching, the allocation clause and the examples. The Windows
prefix component is outside the model, which has Unix byte paths only. -/
def neverMatchesRootedDotDotOrEmpty : Prop :=
  ∀ (s : Shape) (p : List UInt8),
    (RootedPath p ∨ HasDotDotComponent p ∨ NoNormalComponent p) → matchesPath s p = false

/-- The gate alone refuses: `**` matches `a`, yet not `/a`, `a/../b` or `./`, each of which
meets one premise. -/
theorem neverMatchesRootedDotDotOrEmpty_witness :
    matchesPath .all [97] = true ∧
    (RootedPath [47, 97] ∧ matchesPath .all [47, 97] = false) ∧
    (HasDotDotComponent [97, 47, 46, 46, 47, 98] ∧ matchesPath .all [97, 47, 46, 46, 47, 98] = false) ∧
    (NoNormalComponent [46, 47] ∧ matchesPath .all [46, 47] = false) := by
  decide

end Exarch.Spec
