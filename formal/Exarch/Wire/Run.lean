import Exarch.Model.Run
import Exarch.Wire.Json

/-!
# Wire format of the `run` operation (spec 032 plan section 4)
-/

namespace Exarch.Wire

open Lean Exarch.Pattern Exarch.Run

/-- Decodes a token with a closed set of values. -/
def token {α : Type} (what : String) (table : List (String × α)) (j : Json) : Except String α := do
  let s ← j.getStr?
  match table.lookup s with
  | some v => .ok v
  | none => .error s!"unknown {what}: {s}"

/-- Decodes the rewrite object. -/
def rewriteOf (j : Json) : Except String Rewrite := do
  let mode ← str (← field j "mode")
  match mode with
  | "keep" => do let _ ← exactObject j ["mode"]; .ok .keep
  | "flatten" => do let _ ← exactObject j ["mode"]; .ok .flatten
  | "strip" => do
    let o ← exactObject j ["mode", "count"]
    let n ← (← field o "count").getNat?
    if h : 0 < n then .ok (.strip n h) else .error "strip count must be at least 1"
  | other => .error s!"unknown rewrite mode: {other}"

/-- Decodes a pattern list; a refused pattern is a malformed request. -/
def shapesOf (j : Json) : Except String (List Shape) := do
  (← list j).mapM fun x => do
    let s ← str x
    match parse s.toList with
    | .ok shape => .ok shape
    | .error r => .error s!"refused pattern {s}: {r.reasons.map Refusal.token}"

/-- Decodes the run configuration. -/
def configOf (j : Json) : Except String Config := do
  let o ← exactObject j ["existing", "repeats", "rewrite", "include", "exclude"]
  pure {
    existing := ← token "existing" [("skip", .skip), ("overwrite", .overwrite), ("refuse", .refuse)]
      (← field o "existing")
    repeats := ← token "repeats" [("keep_first", .keepFirst), ("refuse", .refuse)]
      (← field o "repeats")
    rewrite := ← rewriteOf (← field o "rewrite")
    includes := ← shapesOf (← field o "include")
    excludes := ← shapesOf (← field o "exclude") }

/-- Decodes a destination slot. -/
def slotOf (j : Json) : Except String Slot := do
  let kind ← str (← field j "kind")
  let node ← match kind with
    | "file" => do
      let o ← exactObject j ["path", "kind", "content"]
      pure (Node.file (← str (← field o "content")))
    | "dir" => do let _ ← exactObject j ["path", "kind"]; pure (Node.dir .implicit)
    | "symlink" => do
      let o ← exactObject j ["path", "kind", "target"]
      pure (Node.symlink (← str (← field o "target")))
    | other => throw s!"unknown slot kind: {other}"
  pure ⟨normComps (← str (← field j "path")), node, false⟩

/-- Decodes an archive entry. -/
def entryOf (j : Json) : Except String Entry := do
  let kind ← str (← field j "kind")
  let name ← str (← field j "name")
  let k ← match kind with
    | "file" => do
      let o ← exactObject j ["name", "kind", "content"]
      pure (Kind.file (← str (← field o "content")))
    | "dir" => do let _ ← exactObject j ["name", "kind"]; pure Kind.dir
    | "symlink" => do
      let o ← exactObject j ["name", "kind", "target"]
      pure (Kind.symlink (← str (← field o "target")))
    | "hardlink" => do
      let o ← exactObject j ["name", "kind", "target"]
      pure (Kind.hardlink (← str (← field o "target")))
    | other => throw s!"unknown entry kind: {other}"
  pure ⟨name, k⟩

/-- A path as text. -/
def pathText (p : Path) : String := String.intercalate "/" p

/-- A destination slot as JSON. -/
def slotJson (s : Slot) : Json :=
  let base := [("path", toJson (pathText s.path))]
  match s.node with
  | .file c => Json.mkObj (base ++ [("kind", toJson "file"), ("content", toJson c)])
  | .dir o => Json.mkObj (base ++ [("kind", toJson "dir"), ("origin", toJson o.token)])
  | .symlink t => Json.mkObj (base ++ [("kind", toJson "symlink"), ("target", toJson t)])

/-- The destination as JSON, sorted by path. -/
def treeJson (t : List Slot) : Json :=
  let sorted := (t.toArray.qsort (fun a b => pathText a.path < pathText b.path)).toList
  Json.arr (sorted.map slotJson).toArray

/-- A disposition as JSON. -/
def dispJson : Disp → Json
  | .extract l => Json.mkObj [("action", toJson "extract"), ("landing", toJson (pathText l))]
  | .skip k => Json.mkObj [("action", toJson "skip"), ("kind", toJson k.token)]

/-- The whole-archive list answer (022 FR-010, FR-043). -/
def listJson (cfg : Config) (es : List Entry) : Json :=
  let at_ := traversalAt es
  let un := if at_.isSome then [] else unmatchedIncludes cfg es
  Json.mkObj [("traversal_at", toJson at_),
    ("unmatched", Json.arr (un.map (fun s => bytesJson (charBytes (display s)))).toArray)]

/-- The `run` operation. -/
def runOp (input : Json) : Except Failure Json := do
  let o ← decoded (exactObject input ["config", "existing_tree", "entries"])
  let cfg ← decoded (field o "config" >>= configOf)
  let pre ← decoded (field o "existing_tree" >>= list >>= (·.mapM slotOf))
  let es ← decoded (field o "entries" >>= list >>= (·.mapM entryOf))
  let listAns := listJson cfg es
  match Exarch.Run.run cfg pre es with
  | .ok s =>
    .ok (Json.mkObj [("result", toJson "accepted"), ("tree", treeJson s.tree),
      ("skips", Json.mkObj [("not_selected", toJson s.notSelected),
        ("stripped_away", toJson s.strippedAway), ("duplicate", if s.countUnsure then Json.null else toJson s.duplicate)]),
      ("dispositions", Json.arr (s.disp.map dispJson).toArray), ("complete", toJson true),
      ("list", listAns)])
  | .error f =>
    match f.halt with
    | .unmodeled why => .error (.unmodeled why.token)
    | .refused cls =>
      .ok (Json.mkObj [("result", toJson "refused"), ("class", toJson cls.token),
        ("at_entry", toJson f.index), ("tree", treeJson f.st.tree),
        ("dispositions", Json.arr (f.st.disp.map dispJson).toArray),
        ("complete", toJson f.complete), ("list", listAns)])

end Exarch.Wire
