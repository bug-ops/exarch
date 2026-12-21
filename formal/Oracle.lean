import Exarch.Model
import Exarch.Wire.Pattern
import Exarch.Wire.Run

/-!
# Oracle process

One request per line on stdin, one reply per line on stdout (spec 032 FR-007). A request is an
object with exactly `op` and `input`. A reply is `{"ok": ...}` or
`{"error": {"kind": ..., "detail": ...}}`; no missing field takes a default.
-/

open Lean Exarch.Wire

/-- The error reply of a kind and detail. -/
def errorReply (kind detail : String) : Json :=
  Json.mkObj [("error", Json.mkObj [("kind", toJson kind), ("detail", toJson detail)])]

/-- Runs a decoded operation and wraps its outcome. -/
def reply (r : Except Failure Json) : Json :=
  match r with
  | .ok j => Json.mkObj [("ok", j)]
  | .error (.malformed e) => errorReply "malformed" e
  | .error (.unmodeled e) => errorReply "unmodeled" e

/-- Answers one request line. -/
def handle (line : String) : Json :=
  match Json.parse line with
  | .error e => errorReply "malformed" e
  | .ok j =>
    match exactObject j ["op", "input"] >>= fun o => (·, o) <$> (field o "op" >>= (·.getStr?)) with
    | .error e => errorReply "malformed" e
    | .ok (op, o) =>
      match field o "input" with
      | .error e => errorReply "malformed" e
      | .ok input =>
        match op with
        | "version" => if input == Json.null then reply (.ok (Json.mkObj [("lean", toJson Lean.versionString)]))
                       else errorReply "malformed" "version takes null"
        | "pattern" => reply (decoded (patternOp input))
        | "select" => reply (decoded (selectOp input))
        | "run" => reply (runOp input)
        | other => errorReply "unknown_op" other

/-- Serves requests until end of input; each reply is flushed so a client can wait on it.
`partial` because the loop ends on input, which no termination measure bounds. -/
partial def serve (i o : IO.FS.Stream) : IO Unit := do
  let line ← i.getLine
  if line.isEmpty then return
  o.putStrLn (handle line).compress
  o.flush
  serve i o

/-- Entry point. -/
def main : IO Unit := do serve (← IO.getStdin) (← IO.getStdout)
