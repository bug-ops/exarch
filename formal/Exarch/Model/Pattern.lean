/-!
# Entry pattern model (spec 023)

Written from the requirement text of `specs/023-entry-selection-glob-patterns` (FR-001 to
FR-025) and `specs/022-extract-entry-selection` FR-006. Pure and total: no IO, no `partial`,
no panicking accessors.

Where the spec fixes no precedence between two refusals, the model reports every refusal the
text makes applicable (`RefusalSet`); the comma-before-brace rule is the only stated order.
-/

namespace Exarch.Pattern

/-- The reasons a pattern is refused at construction (FR-010, FR-011, FR-011a). -/
inductive Refusal where
  /-- No segment is left (FR-010). -/
  | empty
  /-- More than 255 bytes (FR-010). -/
  | tooLong
  /-- A NUL character (FR-010). -/
  | containsNul
  /-- A `..` component, or a pattern that is only `.` (FR-010). -/
  | dotEntry
  /-- A rooted pattern or a drive prefix on the first segment (FR-010). -/
  | absolute
  /-- `**` glued to other characters in a component (FR-011). -/
  | unsupportedWildcard
  /-- Raw text starting with `!`, or a canonical first segment starting with it (FR-011, FR-013). -/
  | leadingNegation
  /-- `{` or `}` without a comma (FR-011). -/
  | braceAlternation
  /-- A negated, POSIX or non-ASCII class (FR-011). -/
  | unsupportedClass
  /-- A class left open at the end of its component (FR-011). -/
  | unterminatedClass
  /-- A class range outside `0-9`, `a-z`, `A-Z`, inverted, or a `-` after a range (FR-002, FR-011). -/
  | invalidClassRange
  /-- Leading or trailing whitespace or control character (FR-010, FR-013). -/
  | paddedWithBlank
  /-- A comma anywhere (FR-010). -/
  | containsComma
  deriving DecidableEq, Repr

/-- The wire token of a refusal, equal to `PatternRefusal::as_str`. -/
def Refusal.token : Refusal → String
  | .empty => "empty"
  | .tooLong => "too_long"
  | .containsNul => "contains_nul"
  | .dotEntry => "dot_entry"
  | .absolute => "absolute"
  | .unsupportedWildcard => "unsupported_wildcard"
  | .leadingNegation => "leading_negation"
  | .braceAlternation => "brace_alternation"
  | .unsupportedClass => "unsupported_class"
  | .unterminatedClass => "unterminated_class"
  | .invalidClassRange => "invalid_class_range"
  | .paddedWithBlank => "padded_with_blank"
  | .containsComma => "contains_comma"

/-- Every refusal the spec text makes applicable to one text; never empty. -/
structure RefusalSet where
  /-- The applicable reasons. -/
  reasons : List Refusal
  /-- A refusal names at least one reason. -/
  nonempty : reasons ≠ []

/-- One atom of a path component pattern (FR-001). -/
inductive Tok where
  /-- One literal byte. -/
  | lit (b : UInt8)
  /-- `?`: exactly one byte. -/
  | any1
  /-- `*`: any run of bytes. -/
  | star
  /-- A positive ASCII class as inclusive byte ranges. -/
  | cls (ranges : List (UInt8 × UInt8))
  deriving DecidableEq, Repr

/-- A pattern segment: the whole-component `**` or a token list (FR-001). -/
inductive Seg where
  /-- `**`: zero or more components. -/
  | dstar
  /-- One component pattern. -/
  | toks (t : List Tok)
  deriving DecidableEq, Repr

/-- The canonical shape (FR-012); `text` fields keep the canonical segment text for display. -/
inductive Shape where
  /-- Selects every entry. -/
  | all
  /-- A single segment matched against any component. -/
  | floating (text : List Char) (t : List Tok)
  /-- A non-empty segment list matched from the root. -/
  | anchored (texts : List (List Char)) (segs : List Seg)

/-! ## Character predicates -/

/-- `char::is_whitespace` or `char::is_control` (FR-010). -/
def isBlankOrControl (c : Char) : Bool :=
  let n := c.toNat
  n ≤ 0x20 || (0x7F ≤ n && n ≤ 0xA0) || n == 0x1680 || (0x2000 ≤ n && n ≤ 0x200A) ||
    n == 0x2028 || n == 0x2029 || n == 0x202F || n == 0x205F || n == 0x3000

/-- ASCII character. -/
def isAscii (c : Char) : Bool := c.toNat < 128

/-- The class range group of a character: digit, lower or upper case letter (FR-002). -/
def group (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some 0
  else if 'a' ≤ c && c ≤ 'z' then some 1
  else if 'A' ≤ c && c ≤ 'Z' then some 2
  else none

/-- The byte of an ASCII character. -/
def byteOf (c : Char) : UInt8 := UInt8.ofNat c.toNat

/-- A range end pair is valid: same group and `lo ≤ hi` (FR-002). -/
def rangeOk (lo hi : Char) : Bool :=
  match group lo, group hi with
  | some a, some b => a == b && lo ≤ hi
  | _, _ => false

/-! ## Tokenizing a component -/

/-- Scanner state inside a component. -/
inductive St where
  /-- Outside a class. -/
  | out
  /-- Right after `[`. -/
  | start
  /-- Inside a class after a member or a range; `afterRange` forbids a further `-` (FR-002). -/
  | body (prev : Char) (acc : List (UInt8 × UInt8)) (afterRange : Bool)

/-- Scans one component; an error lists every refusal the spec allows (FR-011 does not order
`[a-b-é` between a non-ASCII member and a `-` after a range); `toks` accumulates the finished tokens in reverse. -/
def scan : St → List Tok → List Char → Except (List Refusal) (List Tok)
  | .out, toks, [] => .ok toks.reverse
  | .out, toks, '*' :: cs => scan .out (.star :: toks) cs
  | .out, toks, '?' :: cs => scan .out (.any1 :: toks) cs
  | .out, toks, '[' :: cs => scan .start toks cs
  | .out, toks, c :: cs =>
      scan .out (((String.singleton c).toUTF8.toList.map Tok.lit).reverse ++ toks) cs
  | .start, _, [] => .error [.unterminatedClass]
  | .start, toks, c :: cs =>
      if c == '!' || c == '^' || !isAscii c then .error [.unsupportedClass]
      else if c == '[' && cs.head? == some ':' then .error [.unsupportedClass]
      else scan (.body c [(byteOf c, byteOf c)] false) toks cs
  | .body _ _ _, _, [] => .error [.unterminatedClass]
  | .body _ acc _, toks, ']' :: cs => scan .out (.cls acc :: toks) cs
  | .body _ _ _, _, ['-'] => .error [.unterminatedClass]
  | .body _ acc _, toks, '-' :: ']' :: cs => scan .out (.cls ((byteOf '-', byteOf '-') :: acc) :: toks) cs
  | .body prev acc afterRange, toks, '-' :: hi :: cs =>
      if !isAscii hi then .error (if afterRange then [.unsupportedClass, .invalidClassRange] else [.unsupportedClass])
      else if afterRange || !rangeOk prev hi then .error [.invalidClassRange]
      else scan (.body hi ((byteOf prev, byteOf hi) :: acc) true) toks cs
  | .body _ acc _, toks, c :: cs =>
      if !isAscii c then .error [.unsupportedClass]
      else if c == '[' && cs.head? == some ':' then .error [.unsupportedClass]
      else scan (.body c ((byteOf c, byteOf c) :: acc) false) toks cs

/-- `**` occurs inside the component. -/
def hasDoubleStar : List Char → Bool
  | '*' :: '*' :: _ => true
  | _ :: cs => hasDoubleStar cs
  | [] => false

/-- Splits at a separator character, keeping empty pieces. -/
def splitOn (sep : Char) (l : List Char) : List (List Char) :=
  let r := l.foldr (fun c (acc : List Char × List (List Char)) =>
    if c == sep then ([], acc.1 :: acc.2) else (c :: acc.1, acc.2)) ([], [])
  r.1 :: r.2

/-- The refusal one component text causes, if any: the first scan error, else a glued `**`. -/
def segmentRefusals (s : List Char) : List Refusal :=
  if s == ['*', '*'] then []
  else
    (if hasDoubleStar s then [Refusal.unsupportedWildcard] else []) ++
      (match scan .out [] s with
       | .error es => es
       | .ok _ => [])

/-- Component to segment, for a component that passed `segmentRefusals`. -/
def segOf (s : List Char) : Seg :=
  if s == ['*', '*'] then .dstar
  else match scan .out [] s with
    | .ok t => .toks t
    | .error _ => .toks []

/-! ## Canonical segments (FR-012) -/

/-- Collapses runs of `**` segments. -/
def collapse : List (List Char) → List (List Char)
  | [] => []
  | s :: rest =>
      match collapse rest with
      | s' :: r => if s == ['*', '*'] && s' == ['*', '*'] then s' :: r else s :: s' :: r
      | [] => [s]

/-- Drops trailing `**` segments. -/
def dropTrailingStars (l : List (List Char)) : List (List Char) :=
  (l.reverse.dropWhile (· == ['*', '*'])).reverse

/-- The canonical segments of a rewritten text: empty and `.` dropped, `**` runs collapsed,
trailing `**` dropped. -/
def canonical (parts : List (List Char)) : List (List Char) :=
  dropTrailingStars (collapse (parts.filter (fun s => s != [] && s != ['.'])))

/-! ## Construction (FR-010 to FR-013) -/

/-- Every refusal the text makes applicable, in `Refusal` declaration order, without repeats. -/
def refusals (raw : List Char) : List Refusal :=
  let t := raw.map (fun c => if c == '\\' then '/' else c)
  let parts := splitOn '/' t
  let kept := parts.filter (fun s => s != [] && s != ['.'])
  let segs := canonical parts
  let firstReal := segs.find? (· != ['*', '*'])
  let rooted := t.head? == some '/'
  let drive := match kept.head? with
    | some (a :: ':' :: _) => group a == some 1 || group a == some 2
    | _ => false
  let hasComma := t.contains ','
  let all : List Refusal :=
    (if kept.isEmpty && !rooted && t != ['.'] then [Refusal.empty] else []) ++
    (if (t.map Char.utf8Size).sum > 255 then [Refusal.tooLong] else []) ++
    (if t.contains (Char.ofNat 0) then [Refusal.containsNul] else []) ++
    (if parts.contains ['.', '.'] || t == ['.'] then [Refusal.dotEntry] else []) ++
    (if rooted || drive then [Refusal.absolute] else []) ++
    (if kept.any (fun s => s != ['*', '*'] && hasDoubleStar s) then [Refusal.unsupportedWildcard] else []) ++
    (if raw.head? == some '!' || firstReal.any (fun s => s.head? == some '!')
      then [Refusal.leadingNegation] else []) ++
    (if !hasComma && (t.contains '{' || t.contains '}') then [Refusal.braceAlternation] else []) ++
    (kept.flatMap (fun s => (segmentRefusals s).filter (· != Refusal.unsupportedWildcard))) ++
    (if raw.head?.any isBlankOrControl || raw.getLast?.any isBlankOrControl ||
        firstReal.any (fun s => s.head?.any isBlankOrControl) ||
        segs.getLast?.any (fun s => s.getLast?.any isBlankOrControl)
      then [Refusal.paddedWithBlank] else []) ++
    (if hasComma then [Refusal.containsComma] else [])
  all.eraseDups

/-- Parses pattern text (FR-012): the refusals, or the canonical shape. -/
def parse (raw : List Char) : Except RefusalSet Shape :=
  match refusals raw with
  | r :: rs => .error ⟨r :: rs, by simp⟩
  | [] =>
    let t := raw.map (fun c => if c == '\\' then '/' else c)
    let segs := canonical (splitOn '/' t)
    if segs.isEmpty then .ok .all
    else if t.contains '/' then .ok (.anchored segs (segs.map segOf))
    else match segs with
      | [s] => match segOf s with
        | .toks tk => .ok (.floating s tk)
        | .dstar => .ok .all
      | _ => .ok .all

/-- `Display` of a pattern (FR-013). -/
def display : Shape → List Char
  | .all => ['*', '*']
  | .floating s _ => s
  | .anchored [s] _ => s ++ ['/']
  | .anchored l _ => (l.intersperse ['/']).flatten

/-! ## Matching (FR-001, FR-020, FR-021, FR-022) -/

/-- All suffixes of a list, longest first. -/
def suffixes {α : Type} : List α → List (List α)
  | [] => [[]]
  | x :: xs => (x :: xs) :: suffixes xs

/-- All prefixes of a list, shortest first. -/
def prefixes {α : Type} : List α → List (List α)
  | [] => [[]]
  | x :: xs => [] :: (prefixes xs).map (x :: ·)

/-- A byte lies in one of the ranges. -/
def inRanges (rs : List (UInt8 × UInt8)) (b : UInt8) : Bool :=
  rs.any (fun r => r.1 ≤ b && b ≤ r.2)

/-- One component against one token list; `?` and a class consume one byte, `*` any run. -/
def tokMatch : List Tok → List UInt8 → Bool
  | [], s => s.isEmpty
  | .star :: ts, s => (suffixes s).any (tokMatch ts)
  | .lit b :: ts, c :: cs => b == c && tokMatch ts cs
  | .any1 :: ts, _ :: cs => tokMatch ts cs
  | .cls r :: ts, c :: cs => inRanges r c && tokMatch ts cs
  | .lit _ :: _, [] => false
  | .any1 :: _, [] => false
  | .cls _ :: _, [] => false

/-- Components against segments; `**` takes zero or more components. -/
def segsMatch : List Seg → List (List UInt8) → Bool
  | [], cs => cs.isEmpty
  | .dstar :: ss, cs => (suffixes cs).any (segsMatch ss)
  | .toks t :: ss, c :: cs => tokMatch t c && segsMatch ss cs
  | .toks _ :: _, [] => false

/-- FR-020: a floating pattern selects the subtree of any matching component, an anchored one
the subtree of a matched leading run of components. -/
def matchComps : Shape → List (List UInt8) → Bool
  | .all, _ => true
  | .floating _ t, cs => cs.any (tokMatch t)
  | .anchored _ segs, cs => (prefixes cs).any (fun p => !p.isEmpty && segsMatch segs p)

/-- Splits bytes at `/`, keeping empty pieces. -/
def splitBytes (p : List UInt8) : List (List UInt8) :=
  let r := p.foldr (fun b (acc : List UInt8 × List (List UInt8)) =>
    if b == 47 then ([], acc.1 :: acc.2) else (b :: acc.1, acc.2)) ([], [])
  r.1 :: r.2

/-- The `Normal` components of a path: empty and `.` pieces dropped (FR-021). -/
def normalComps (p : List UInt8) : List (List UInt8) :=
  (splitBytes p).filter (fun c => !c.isEmpty && c != [46])

/-- FR-021: a rooted path, a `..` component or no component never matches. -/
def matchesPath (s : Shape) (p : List UInt8) : Bool :=
  let cs := normalComps p
  if p.head? == some 47 || cs.any (· == [46, 46]) || cs.isEmpty then false
  else matchComps s cs

/-- FR-025 with spec 022 FR-006: an entry is selected iff it matches an include (or there is
none) and no exclude. -/
def selects (includes excludes : List Shape) (p : List UInt8) : Bool :=
  (includes.isEmpty || includes.any (matchesPath · p)) && !excludes.any (matchesPath · p)

end Exarch.Pattern
