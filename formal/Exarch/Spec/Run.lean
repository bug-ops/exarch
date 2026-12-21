import Exarch.Model.Run

/-!
# Statements about extraction runs (spec 030)

Level L1 statements over the model in `Exarch.Model.Run`, with a witness that the premises can
hold. Proofs are in `Exarch.Proofs.Run`.
-/

namespace Exarch.Spec

open Exarch.Run

/-- The landing decision refuses with `repeatedPath`. -/
abbrev RefusesRepeat (r : Except Halt St) : Prop :=
  match r with
  | .error (.refused .repeatedPath) => True
  | _ => False

/-- 030 FR-002: "WHEN `repeats` is `Refuse` and an entry's landing holds an occupant that this
run made THE SYSTEM SHALL refuse the entry with `RepeatedPath` under every `ExistingFiles`
mode, except a directory entry over a directory (which also covers implicit parent
directories)".

This is stated over `place`, one landing decision, not over `run`. The premises are that no
ancestor of the landing blocks it (a blocker is decided first, by other requirements) and that
the occupant is made by this run. It does not say what `run` answers: pass 2 checks the
hardlink target before the repeat, so a hardlink over a made file is refused in `run` with
`hardlink_target_absent`, not `repeated_path`. Left out: that run-level behaviour, the payload
of the violation (FR-003) and the `PolicySetting` that relaxes it. -/
def repeatedPathRefused : Prop :=
  ∀ (cfg : Config) (s : St) (p : Path) (n : Node) (hard : Bool) (occ : Slot),
    cfg.repeats = .refuse → (∃ u, blocker s.tree p = .ok u) → lookup s.tree p = some occ →
    occ.made = true →
    (¬ (n.isDir = true ∧ occ.node.isDir = true) → RefusesRepeat (place cfg s p n hard)) ∧
    (n.isDir = true ∧ occ.node.isDir = true → ¬ RefusesRepeat (place cfg s p n hard))

/-- The premises hold on a made file at `a` (no ancestor blocks it, the lookup finds the made
slot), and an arriving file is then refused under each `ExistingFiles` mode; on a made directory
at `a` an arriving directory is not refused. -/
theorem repeatedPathRefused_witness :
    let slot : Slot := ⟨["a"], .file "x", true⟩
    let dirSlot : Slot := ⟨["a"], .dir .named, true⟩
    ((∃ u, blocker [slot] ["a"] = .ok u) ∧ lookup [slot] ["a"] = some slot ∧ slot.made = true ∧
      ∀ e : Existing,
        RefusesRepeat (place ⟨e, .refuse, .keep, [], []⟩ ⟨[slot], 0, 0, 0, [], [], false⟩ ["a"] (.file "y") false)) ∧
    (lookup [dirSlot] ["a"] = some dirSlot ∧ dirSlot.made = true ∧
      ¬ RefusesRepeat (place ⟨.skip, .refuse, .keep, [], []⟩ ⟨[dirSlot], 0, 0, 0, [], [], false⟩ ["a"] (.dir .named) false)) := by
  intro slot dirSlot
  refine ⟨⟨⟨(), rfl⟩, rfl, rfl, fun e => ?_⟩, rfl, rfl, ?_⟩
  · cases e <;> exact trivial
  · intro h; exact h

end Exarch.Spec
