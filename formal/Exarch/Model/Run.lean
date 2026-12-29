import Exarch.Model.Pattern

/-!
# Extraction run model (specs 022, 030, 003, 019, 001)

One TAR extraction on Linux semantics, written from the requirement text. The domain is the
post-validation part of spec 022 FR-010: the `..`-component refusal (its first step) and
everything after it. Resolution of links through the destination tree (spec 001) is outside the
domain and answered `unmodeled`, as is every point the spec text leaves undecided
(spec 032 FR-005); each such answer names a reason that cites the open issue.

Order of a run (022 FR-010, FR-043): entries are processed in archive order and the first
entry refusal stops the run; then an include that matched no entry refuses the run; then the
hardlinks are materialized, in archive order.
-/

namespace Exarch.Run

open Exarch.Pattern

/-- A path as normal components. -/
abbrev Path := List String

/-- `ExistingFiles` (003 FR-058). -/
inductive Existing where
  /-- Skip an occupied landing. -/
  | skip
  /-- Replace where the kinds allow. -/
  | overwrite
  /-- Refuse an occupant the run did not make. -/
  | refuse
  deriving DecidableEq, Repr

/-- `RepeatedPaths` (030 FR-001). -/
inductive Repeats where
  /-- The first entry wins. -/
  | keepFirst
  /-- Refuse an occupant this run made. -/
  | refuse
  deriving DecidableEq, Repr

/-- `PathRewrite` (022 FR-002, FR-060): one type, so strip and flatten cannot combine. -/
inductive Rewrite where
  /-- Land entries under their own names. -/
  | keep
  /-- Remove `n ≥ 1` leading components. -/
  | strip (n : Nat) (pos : 0 < n)
  /-- Land regular files by their final component. -/
  | flatten

/-- The run configuration; links are always allowed, every other policy is the default. -/
structure Config where
  /-- Policy for an occupied landing. -/
  existing : Existing
  /-- Policy for a landing this run already made. -/
  repeats : Repeats
  /-- Path rewrite. -/
  rewrite : Rewrite
  /-- Include patterns. -/
  includes : List Shape
  /-- Exclude patterns. -/
  excludes : List Shape

/-- An archive entry kind. -/
inductive Kind where
  /-- A regular file with its content. -/
  | file (content : String)
  /-- A directory. -/
  | dir
  /-- A symbolic link with its target text. -/
  | symlink (target : String)
  /-- A hardlink with its target entry name. -/
  | hardlink (target : String)
  deriving DecidableEq

/-- An archive entry as the archive spells it. -/
structure Entry where
  /-- The name text. -/
  name : String
  /-- The kind. -/
  kind : Kind

/-- How a directory came to exist: `020` FR-013 says parent directories are not announced to a
sink, and a directory entry the archive names is delivered exactly once, also over a directory a
parent already made (#1490). -/
inductive DirOrigin where
  /-- Made by a directory entry. -/
  | named
  /-- Made as the parent of another landing. -/
  | implicit
  /-- A directory entry named a directory that a parent had already made. -/
  | namedOverImplicit
  deriving DecidableEq

/-- Wire token of a directory origin. -/
def DirOrigin.token : DirOrigin → String
  | .named => "named"
  | .implicit => "implicit"
  | .namedOverImplicit => "named_over_implicit"

/-- What a path holds in the destination. -/
inductive Node where
  /-- A regular file. -/
  | file (content : String)
  /-- A directory. -/
  | dir (origin : DirOrigin)
  /-- A symbolic link. -/
  | symlink (target : String)
  deriving DecidableEq

/-- A destination path and what it holds; `made` when this run made it. -/
structure Slot where
  /-- The path. -/
  path : Path
  /-- The content. -/
  node : Node
  /-- Made by this run. -/
  made : Bool

/-- The error classes of FR-010's comparison. -/
inductive ErrClass where
  /-- A `..` component in an entry name (022 FR-010). -/
  | pathTraversal
  /-- A landing this run made holds an occupant again (030 FR-002). -/
  | repeatedPath
  /-- A file or directory occupant blocks the landing (003 FR-058, 001 FR-026). -/
  | destinationOccupied
  /-- A symlink occupant blocks the landing (001 FR-026). -/
  | replacesSymlink
  /-- An entry, or a left-out entry's landing, lies below a file (022 FR-011). -/
  | belowFile
  /-- A hardlink target is not extracted: the selection leaves it out, or its carrier entry was
  skipped over an existing file or directory (022 FR-032). -/
  | hardlinkTargetNotExtracted
  /-- No entry of the run writes a hardlink target (022 FR-032, 019 FR-065). -/
  | hardlinkTargetAbsent
  /-- Several entries collided on a hardlink target under a strip (022 FR-032). -/
  | hardlinkTargetAmbiguous
  /-- A hardlink target is a directory (022 FR-032, 019 FR-065; no typed class in the spec). -/
  | hardlinkTargetDirectory
  /-- A selected link under flatten (022 FR-062). -/
  | linkUnderFlatten
  /-- An include matched no entry (022 FR-043). -/
  | unmatchedInclude
  deriving DecidableEq, Repr

/-- Wire token of an error class. -/
def ErrClass.token : ErrClass → String
  | .pathTraversal => "path_traversal"
  | .repeatedPath => "repeated_path"
  | .destinationOccupied => "destination_occupied"
  | .replacesSymlink => "replaces_symlink"
  | .belowFile => "below_file"
  | .hardlinkTargetNotExtracted => "hardlink_target_not_extracted"
  | .hardlinkTargetAbsent => "hardlink_target_absent"
  | .hardlinkTargetAmbiguous => "hardlink_target_ambiguous"
  | .hardlinkTargetDirectory => "hardlink_target_directory"
  | .linkUnderFlatten => "link_under_flatten"
  | .unmatchedInclude => "unmatched_include"

/-- Why the model gives no answer. Every reason is narrow to its undecided sub-case and names the
spec text that leaves it open (032 FR-005, FR-006). -/
inductive Unmodeled where
  /-- A landing, a would-be landing or a link target has a symlink in its path: link resolution
  is spec 001's model, out of scope for 032. -/
  | linkInPath
  /-- A directory entry meets a symlink that leads to a directory (or to another link): accepted
  by 001 FR-026, which needs link resolution. -/
  | dirOverSymlink
  /-- A link target with a `..` component: its resolution is spec 001's link resolution, which is
  not modelled (#1459, #1479). -/
  | linkTargetDotDot
  deriving DecidableEq, Repr

/-- Wire token of an unmodeled reason. -/
def Unmodeled.token : Unmodeled → String
  | .linkInPath => "link_in_path (001 resolution, 032 out of scope)"
  | .dirOverSymlink => "dir_over_symlink_to_directory (001 FR-026 resolution)"
  | .linkTargetDotDot => "link_target_dot_dot (#1459, #1479)"

/-- A reason to stop before the end. -/
inductive Halt where
  /-- A refusal. -/
  | refused (cls : ErrClass)
  /-- No modelled answer. -/
  | unmodeled (why : Unmodeled)

/-- The disposition `list` gives a skipped entry. -/
inductive SkipKind where
  /-- Left out by the selection. -/
  | notSelected
  /-- Stripped away. -/
  | strippedAway
  /-- A repeat of a path this run made. -/
  | duplicate
  deriving DecidableEq

/-- Wire token of a skip kind. -/
def SkipKind.token : SkipKind → String
  | .notSelected => "not_selected"
  | .strippedAway => "stripped_away"
  | .duplicate => "duplicate"

/-- What happens to one entry. -/
inductive Disp where
  /-- Extracted at this landing. -/
  | extract (landing : Path)
  /-- Skipped. -/
  | skip (kind : SkipKind)

/-- A selected hardlink waiting for the second pass. -/
structure Pending where
  /-- Its entry index. -/
  index : Nat
  /-- Its landing. -/
  landing : Path
  /-- Its target name text. -/
  target : String

/-- The state of a run. -/
structure St where
  /-- The destination. -/
  tree : List Slot
  /-- Duplicates skipped. -/
  duplicate : Nat := 0
  /-- Entries not selected. -/
  notSelected : Nat := 0
  /-- Entries stripped away. -/
  strippedAway : Nat := 0
  /-- Dispositions of the entries seen, in order. -/
  disp : List Disp := []
  /-- Hardlinks waiting, newest last. -/
  pending : List Pending := []
  /-- A symlink repeated its own target under Overwrite: 003 FR-058 and 019 FR-044 say it
  succeeds and are silent on the skip accounting, so the duplicate count is not decided. -/
  countUnsure : Bool := false

/-- A stopped run: why, at which entry, and the state it stopped in. -/
structure Fail where
  /-- The reason. -/
  halt : Halt
  /-- The entry, `none` for a whole-archive refusal. -/
  index : Option Nat
  /-- The state. -/
  st : St
  /-- Every entry was seen (the first pass finished). -/
  complete : Bool
  /-- The unmatched includes of an `unmatchedInclude` refusal. -/
  unmatched : List Shape := []

/-! ## Paths -/

/-- A string split at `/`. -/
def splitName (s : String) : List String := (splitOn '/' s.toList).map String.ofList

/-- The normal components of a name: empty and `.` dropped (022 FR-013). -/
def normComps (s : String) : Path := (splitName s).filter (fun c => c != "" && c != ".")

/-- A name or link target holds a `..` component, leading or inner; the link resolution of spec 001
a target with one needs is not modelled (#1459, #1479). -/
def hasDotDot (s : String) : Bool := (splitName s).contains ".."

/-- Bytes of a path. -/
def pathBytes (p : Path) : List UInt8 := (String.intercalate "/" p).toUTF8.toList

/-- 022 FR-006. -/
def selected (cfg : Config) (cs : Path) : Bool := selects cfg.includes cfg.excludes (pathBytes cs)

/-- The landing a rewrite alone gives (022 FR-013, FR-014, FR-060, FR-062); `none` is stripped
away. -/
def landing (r : Rewrite) (k : Kind) (cs : Path) : Option Path :=
  match r with
  | .keep => some cs
  | .strip n _ => if cs.length ≤ n then none else some (cs.drop n)
  | .flatten => match k with
    | .dir => none
    | _ => cs.getLast?.map (fun x => [x])

/-- Proper non-empty prefixes, shortest first. -/
def properPrefixes (p : Path) : List Path :=
  (prefixes p).filter (fun q => !q.isEmpty && q.length < p.length)

/-- The slot at a path. -/
def lookup (t : List Slot) (p : Path) : Option Slot := t.find? (fun s => s.path == p)

/-- The first ancestor that blocks a landing: a file refuses (022 FR-011), a symlink needs
resolution. -/
def blocker (t : List Slot) (p : Path) : Except Halt Unit :=
  (properPrefixes p).forM fun q =>
    match lookup t q with
    | some ⟨_, .file _, _⟩ => .error (.refused .belowFile)
    | some ⟨_, .symlink _, _⟩ => .error (.unmodeled .linkInPath)
    | _ => .ok ()

/-! ## Placing one node -/

/-- Creates `p`, with its missing parents as implicit directories. -/
def create (t : List Slot) (p : Path) (n : Node) : List Slot :=
  (properPrefixes p).foldl
      (fun acc q => if (lookup acc q).isSome then acc else acc ++ [⟨q, .dir .implicit, true⟩]) t
    ++ [⟨p, n, true⟩]

/-- Replaces the node at `p`, which this run now made. -/
def replace (t : List Slot) (p : Path) (n : Node) : List Slot :=
  t.map (fun s => if s.path == p then ⟨p, n, true⟩ else s)

/-- Whether a node is a directory. -/
def Node.isDir : Node → Bool
  | .dir _ => true
  | _ => false

/-- The refusal for an occupant that cannot be replaced. -/
def occupantRefusal : Node → Halt
  | .symlink _ => .refused .replacesSymlink
  | .file _ | .dir _ => .refused .destinationOccupied

/-- Counts a duplicate skip. -/
def dup (s : St) : St := { s with duplicate := s.duplicate + 1 }

/-- What one arriving node does at landing `p` (022 FR-020, 030 FR-002, 003 FR-058, 001 FR-026,
019 FR-043, FR-044). `hard` marks a hardlink, which no policy replaces. -/
def place (cfg : Config) (s : St) (p : Path) (n : Node) (hard : Bool) : Except Halt St := do
  blocker s.tree p
  match lookup s.tree p with
  | none => pure { s with tree := create s.tree p n }
  | some occ =>
    if occ.made && cfg.repeats == .refuse && !(n.isDir && occ.node.isDir) then
      throw (.refused .repeatedPath)
    else match n, occ.node with
      | .dir _, .dir _ =>
          pure (match occ.node with
            | .dir .implicit =>
              if occ.made then { s with tree := replace s.tree p (.dir .namedOverImplicit) } else s
            | _ => s)
      | .dir _, .symlink t =>
          -- 001 FR-026: a link that leads to a directory inside is accepted (needs resolution);
          -- a dangling link or one that leads to a file is refused
          let r := p.dropLast ++ normComps t
          if r.isEmpty then throw (.unmodeled .dirOverSymlink)
          else match lookup s.tree r with
            | none => throw (.refused .replacesSymlink)
            | some ⟨_, .file _, _⟩ => throw (.refused .replacesSymlink)
            | some ⟨_, .dir _, _⟩ | some ⟨_, .symlink _, _⟩ => throw (.unmodeled .dirOverSymlink)
      | .dir _, .file _ => throw (.refused .destinationOccupied)
      | .file _, .dir _ | .symlink _, .dir _ =>
          -- 019 FR-044: only a caller that skips existing entries gets past a directory
          match cfg.existing with
          | .skip => pure (dup s)
          | _ => throw (.refused .destinationOccupied)
      | .file _, .file _ | .file _, .symlink _ | .symlink _, .file _ | .symlink _, .symlink _ =>
        match cfg.existing with
        | .skip => pure (dup s)
        | .refuse => if occ.made then pure (dup s) else throw (.refused .destinationOccupied)
        | .overwrite =>
          if hard then throw (occupantRefusal occ.node)
          else match n, occ.node with
            | .file c, .file _ => pure { s with tree := replace s.tree p (.file c) }
            -- 022 FR-020, 003 FR-058 (#1441, #1493): a symlink replaces a file
            | .symlink a, .file _ => pure { s with tree := replace s.tree p (.symlink a) }
            | .symlink a, .symlink b =>
                if a == b then pure { s with countUnsure := true }
                else throw (.refused .replacesSymlink)
            | .file _, .symlink _ | .dir _, _ | .symlink _, .dir _ | .file _, .dir _ =>
              throw (occupantRefusal occ.node)

/-! ## First pass -/

/-- Wraps a halt with the position it happened at. -/
def failAt (s : St) (i : Nat) (h : Halt) : Fail := ⟨h, some i, s, false, []⟩

/-- Lifts a placement result, recording the disposition of entry `i`. -/
def placed (cfg : Config) (s : St) (i : Nat) (p : Path) (n : Node) : Except Fail St :=
  match place cfg s p n false with
  | .error h => .error (failAt s i h)
  | .ok s' =>
    let d := if s'.duplicate > s.duplicate then Disp.skip .duplicate else Disp.extract p
    .ok { s' with disp := s.disp ++ [d] }

/-- One entry of the first pass. -/
def step (cfg : Config) (s : St) (i : Nat) (e : Entry) : Except Fail St :=
  if hasDotDot e.name then .error (failAt s i (.refused .pathTraversal))
  else
    let cs := normComps e.name
    if !selected cfg cs then
      match landing cfg.rewrite e.kind cs with
      | some p =>
        match blocker s.tree p with
        | .error h => .error (failAt s i h)
        | .ok () => .ok { s with notSelected := s.notSelected + 1, disp := s.disp ++ [.skip .notSelected] }
      | none => .ok { s with notSelected := s.notSelected + 1, disp := s.disp ++ [.skip .notSelected] }
    else
      let isLink := match e.kind with | .symlink _ | .hardlink _ => true | .file _ | .dir => false
      match cfg.rewrite with
      | .flatten =>
        if isLink then .error (failAt s i (.refused .linkUnderFlatten)) else core cfg s i e cs
      | .keep | .strip _ _ => core cfg s i e cs
where
  /-- A selected entry that is not a link under flatten. -/
  core (cfg : Config) (s : St) (i : Nat) (e : Entry) (cs : Path) : Except Fail St :=
    match landing cfg.rewrite e.kind cs with
    | none =>
      .ok { s with strippedAway := s.strippedAway + 1, disp := s.disp ++ [.skip .strippedAway] }
    | some p =>
      match e.kind with
      | .file c => placed cfg s i p (.file c)
      | .dir => placed cfg s i p (.dir .named)
      | .symlink t =>
        if hasDotDot t then .error (failAt s i (.unmodeled .linkTargetDotDot))
        else placed cfg s i p (.symlink t)
      | .hardlink t =>
        if hasDotDot t then .error (failAt s i (.unmodeled .linkTargetDotDot)) else
        .ok { s with disp := s.disp ++ [.extract p], pending := s.pending ++ [⟨i, p, t⟩] }

/-- The first pass over all entries. -/
def pass1 (cfg : Config) : Nat → List Entry → St → Except Fail St
  | _, [], s => .ok s
  | i, e :: es, s => do
    let s' ← step cfg s i e
    pass1 cfg (i + 1) es s'

/-! ## Includes -/

/-- Includes that match no entry of the whole archive (022 FR-043): hits count on the normalized
name before stripping, for every entry kind, also entries that are left out or refused. -/
def unmatchedIncludes (cfg : Config) (es : List Entry) : List Shape :=
  cfg.includes.filter (fun i => !es.any (fun e => matchesPath i (pathBytes (normComps e.name))))

/-- Index of the first entry with a `..` component: where `list` stops (022 FR-010). -/
def traversalAt (es : List Entry) : Option Nat :=
  (es.zipIdx.find? (fun (e, _) => hasDotDot e.name)).map (·.2)

/-! ## Hardlink pass (022 FR-031, FR-032, FR-043) -/

/-- Entries that land on `q` as a file: only a file entry carries a hardlink target (022 FR-032). -/
def claimants (cfg : Config) (es : List Entry) (q : Path) : Nat :=
  (es.filter (fun e =>
    !hasDotDot e.name && selected cfg (normComps e.name) &&
    (match e.kind with | .file _ => true | .dir => false | .symlink _ => false | .hardlink _ => false) &&
    landing cfg.rewrite e.kind (normComps e.name) == some q)).length

/-- Whether an admitted entry names `q` as a directory or implies it by landing below it
(022 FR-032); what the destination held before the run does not matter. -/
def namesDirectory (cfg : Config) (es : List Entry) (q : Path) : Bool :=
  es.any (fun e =>
    !hasDotDot e.name && selected cfg (normComps e.name) &&
    (match landing cfg.rewrite e.kind (normComps e.name) with
      | some p => (properPrefixes p).contains q || (match e.kind with | .dir => p == q | _ => false)
      | none => false))

/-- Colliding entries at `q` (022 FR-032): the file, symlink and hardlink entries that land there.
Symlinks with the same target count once, and a hardlink whose own target lands on `q` does not
count, since it repeats the content it finds. A directory entry never collides. -/
def colliders (cfg : Config) (es : List Entry) (q : Path) : Nat :=
  let landed := es.filter (fun e =>
    !hasDotDot e.name && selected cfg (normComps e.name) &&
    landing cfg.rewrite e.kind (normComps e.name) == some q)
  let contents := landed.filter (fun e =>
    match e.kind with
    | .file _ => true
    | .hardlink t =>
      !(selected cfg (normComps t) && landing cfg.rewrite e.kind (normComps t) == some q)
    | .dir | .symlink _ => false)
  let targets := landed.filterMap (fun e =>
    match e.kind with
    | .symlink t => some t
    | .file _ | .hardlink _ | .dir => none)
  contents.length + targets.eraseDups.length

/-- Whether the rewrite is a strip. -/
def Rewrite.isStrip : Rewrite → Bool
  | .strip _ _ => true
  | _ => false

/-- The landings of the symlinks of the run: archive entries and installed slots. -/
def symlinkLandings (cfg : Config) (pre : List Slot) (es : List Entry) : List Path :=
  (es.filterMap (fun e =>
    match e.kind with
    | .symlink _ =>
      if hasDotDot e.name || !selected cfg (normComps e.name) then none
      else landing cfg.rewrite e.kind (normComps e.name)
    | _ => none)) ++
  (pre.filterMap (fun x => match x.node with | .symlink _ => some x.path | _ => none))

/-- Whether a path is, or lies below, one of the symlink landings. -/
def throughSymlink (links : List Path) (q : Path) : Bool :=
  (q :: properPrefixes q).any (links.contains ·)

/-- Whether a hardlink landing on `q` names its target apart from `q` but through a symlink, an
archive entry or a slot of `pre`: it may then sit on its own target, which `colliders` cannot
tell, so link resolution is needed. -/
def linksThroughSymlink (cfg : Config) (pre : List Slot) (es : List Entry) (q : Path) : Bool :=
  es.any (fun e =>
    !hasDotDot e.name && selected cfg (normComps e.name) &&
    landing cfg.rewrite e.kind (normComps e.name) == some q &&
    (match e.kind with
      | .hardlink t =>
        selected cfg (normComps t) &&
          (match landing cfg.rewrite e.kind (normComps t) with
            | some p => p != q && throughSymlink (symlinkLandings cfg pre es) p
            | none => false)
      | .file _ | .dir | .symlink _ => false))

/-- The landings of the file entries the selection leaves out. -/
def leftOutLandings (cfg : Config) (es : List Entry) : List Path :=
  es.filterMap (fun e =>
    match e.kind with
    | .file _ =>
      if hasDotDot e.name || selected cfg (normComps e.name) then none
      else landing cfg.rewrite e.kind (normComps e.name)
    | .dir | .symlink _ | .hardlink _ => none)

/-- The halt of a hardlink whose landing `q` the run made nothing at and no admitted file entry
claims: a left-out file landing there counts as not extracted (022 FR-032). A left-out landing at
or below an archive symlink may lead to `q`, which needs link resolution. -/
def nothingMade (cfg : Config) (es : List Entry) (q : Path) : Halt :=
  let left := leftOutLandings cfg es
  if left.contains q then .refused .hardlinkTargetNotExtracted
  else if left.any (throughSymlink (symlinkLandings cfg [] es)) then .unmodeled .linkInPath
  else .refused .hardlinkTargetAbsent

/-- Materializes one hardlink. -/
def link (cfg : Config) (es : List Entry) (s : St) (h : Pending) :
    Except Fail St :=
  let fail := fun x => Except.error (Fail.mk x (some h.index) s true [])
  if hasDotDot h.target then fail (.unmodeled .linkTargetDotDot)
  else
    let cs := normComps h.target
    let notExtracted := fail (.refused .hardlinkTargetNotExtracted)
    if !selected cfg cs then notExtracted
    else match landing cfg.rewrite (.hardlink h.target) cs with
      | none => notExtracted
      | some q =>
        if colliders cfg es q > 1 && cfg.rewrite.isStrip then
          if linksThroughSymlink cfg s.tree es q then fail (.unmodeled .linkInPath)
          else fail (.refused .hardlinkTargetAmbiguous)
        else match lookup s.tree q with
          | some ⟨_, .file c, true⟩ =>
            match place cfg s h.landing (.file c) true with
            | .error x => fail x
            | .ok s' =>
              let d := if s'.duplicate > s.duplicate then Disp.skip .duplicate else Disp.extract h.landing
              .ok { s' with disp := s.disp.set h.index d }
          | some ⟨_, .file _, false⟩ =>
            if claimants cfg es q > 0 then notExtracted else fail (nothingMade cfg es q)
          | some ⟨_, .dir _, true⟩ => fail (.refused .hardlinkTargetDirectory)
          | some ⟨_, .dir _, false⟩ =>
            if namesDirectory cfg es q then fail (.refused .hardlinkTargetDirectory)
            else if claimants cfg es q > 0 then notExtracted else fail (nothingMade cfg es q)
          | some _ => fail (.unmodeled .linkInPath)
          | none => fail (nothingMade cfg es q)

/-- The hardlink pass: the links are materialized in archive order. -/
def pass2 (cfg : Config) (es : List Entry) : List Pending → St → Except Fail St
  | [], s => .ok s
  | h :: rest, s => do pass2 cfg es rest (← link cfg es s h)

/-- Whether a link of the entries that matter needs link resolution: a hardlink target at or below
a symlink (hardlinks of index below `hardBound`), or a symlink whose target resolves at or below a
symlink, itself included (symlinks of index below `symBound`). The bounds leave out the entries a
run never reaches. -/
def needsResolution (cfg : Config) (pre : List Slot) (es : List Entry) (symBound hardBound : Nat) :
    Bool :=
  let links := symlinkLandings cfg pre es
  es.zipIdx.any (fun (e, i) =>
    match e.kind with
    | .hardlink t =>
      let cs := normComps t
      i < hardBound && selected cfg cs &&
        (match landing cfg.rewrite e.kind cs with
          | some q => throughSymlink links q
          | none => false)
    | .symlink t =>
      i < symBound && !hasDotDot e.name && selected cfg (normComps e.name) &&
        (match landing cfg.rewrite e.kind (normComps e.name) with
          | some p => throughSymlink links (p.dropLast ++ normComps t)
          | none => false)
    | _ => false)

/-- Runs the whole extraction: first pass, include check, hardlink pass. The target of a hardlink
is judged in the hardlink pass only (019 FR-065, 022 FR-043): a target the selection leaves out
is refused there, after every entry was seen and the includes were checked. -/
def run (cfg : Config) (pre : List Slot) (es : List Entry) : Except Fail St :=
  let n := es.length
  let un := unmatchedIncludes cfg es
  let (r, symBound, hardBound) : Except Fail St × Nat × Nat :=
    match pass1 cfg 0 es { tree := pre } with
    | .error f => (.error f, f.index.getD n, 0)
    | .ok s =>
      if !un.isEmpty then (.error ⟨.refused .unmatchedInclude, none, s, true, un⟩, n, 0)
      else match pass2 cfg es s.pending s with
        | .error f => (.error f, n, f.index.getD n + 1)
        | .ok s' => (.ok s', n, n)
  if needsResolution cfg pre es symBound hardBound then
    .error ⟨.unmodeled .linkInPath, none, { tree := pre }, true, []⟩
  else r

end Exarch.Run
