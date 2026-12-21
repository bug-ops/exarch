//! Client of the Lean oracle process and the shared proptest settings of
//! `oracle_diff.rs` (spec 032 FR-007, FR-008).
//!
//! The oracle reads one JSON request per line on stdin and answers one line on
//! stdout: `{"ok": ...}` or `{"error": {"kind": ..., "detail": ...}}`.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::io::BufReader;
use std::io::Write;
use std::process::Child;
use std::process::ChildStdin;
use std::process::ChildStdout;
use std::process::Command;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::SystemTime;

use proptest::test_runner::Config;
use proptest::test_runner::RngSeed;
use serde_json::Value;
use serde_json::json;

const ORACLE_VAR: &str = "FORMAL_ORACLE";
const SEED_VAR: &str = "PROPTEST_RNG_SEED";

/// What the model answers to a well-formed request.
pub enum Reply {
    /// The `ok` payload.
    Ok(Value),
    /// The model gives no answer for the case, with the reason it names.
    Unmodeled(String),
}

/// A running oracle. The process is killed when the client is dropped.
pub struct Oracle {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    /// Starts the oracle named by `FORMAL_ORACLE`.
    ///
    /// There is no default path: a default would reach outside the package.
    ///
    /// # Panics
    ///
    /// When the variable is unset or the binary cannot be spawned, naming the
    /// build step that produces it.
    pub fn start() -> Self {
        let path = std::env::var_os(ORACLE_VAR).unwrap_or_else(|| {
            panic!("{ORACLE_VAR} is not set; run `lake build` in formal/ and point it at .lake/build/bin/oracle")
        });
        let mut child = Command::new(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| {
                panic!(
                    "cannot spawn {} ({e}); run `lake build` in formal/ first",
                    path.to_string_lossy()
                )
            });
        let stdin = child.stdin.take().expect("stdin was piped");
        let stdout = BufReader::new(child.stdout.take().expect("stdout was piped"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    /// Sends one request and returns the reply.
    ///
    /// # Panics
    ///
    /// On an exit, a non-JSON line, or a `malformed` or `unknown_op` reply,
    /// with the request line.
    pub fn call_raw(&mut self, op: &str, input: &Value) -> Reply {
        let request = json!({ "op": op, "input": input }).to_string();
        writeln!(self.stdin, "{request}")
            .and_then(|()| self.stdin.flush())
            .unwrap_or_else(|e| panic!("oracle write failed ({e}) for request {request}"));
        let mut line = String::new();
        let read = self
            .stdout
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("oracle read failed ({e}) for request {request}"));
        assert!(read > 0, "oracle exited before answering request {request}");
        let mut reply: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("oracle reply is not JSON ({e}): {line:?} for {request}"));
        if let Some(ok) = reply.get_mut("ok") {
            return Reply::Ok(ok.take());
        }
        let error = &reply["error"];
        if error["kind"] == "unmodeled" {
            return Reply::Unmodeled(error["detail"].as_str().unwrap_or_default().to_owned());
        }
        panic!("oracle error reply {line:?} for request {request}")
    }

    /// Sends one request that the model must answer.
    ///
    /// # Panics
    ///
    /// As [`call_raw`](Self::call_raw), and on an `unmodeled` reply.
    pub fn call(&mut self, op: &str, input: &Value) -> Value {
        match self.call_raw(op, input) {
            Reply::Ok(value) => value,
            Reply::Unmodeled(why) => panic!("op {op} answered unmodeled ({why})"),
        }
    }

    /// The Lean version the oracle was built with.
    pub fn lean_version(&mut self) -> String {
        self.call("version", &Value::Null)["lean"]
            .as_str()
            .expect("version reply names a string")
            .to_owned()
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The seed, case count and oracle version one test runs under; part of every
/// failure message so a run can be repeated.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The proptest RNG seed.
    pub seed: u64,
    /// The case count of each generated run.
    pub cases: u32,
    /// The Lean version of the oracle binary.
    pub lean: String,
}

impl Settings {
    /// `PROPTEST_RNG_SEED` when set, else a drawn seed; cases from
    /// `PROPTEST_CASES` (the proptest default otherwise).
    pub fn new(oracle: &mut Oracle) -> Self {
        let seed = std::env::var(SEED_VAR).map_or_else(
            |_| draw_seed(),
            |v| {
                v.parse().unwrap_or_else(|_| {
                    panic!("{SEED_VAR}={v:?} is not an unsigned 64-bit integer")
                })
            },
        );
        Self {
            seed,
            cases: Config::default().cases,
            lean: oracle.lean_version(),
        }
    }

    /// A proptest configuration with this seed and no failure persistence: the
    /// regression list of the test file is the only memory of past failures.
    pub fn config(&self) -> Config {
        Config {
            cases: self.cases,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(self.seed),
            ..Config::default()
        }
    }

    /// The header of every failure message.
    pub fn describe(&self, op: &str) -> String {
        format!(
            "op={op} seed={} cases={} lean={}",
            self.seed, self.cases, self.lean
        )
    }
}

fn draw_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mixed = nanos ^ (u128::from(std::process::id()) << 64);
    u64::try_from(mixed % u128::from(u64::MAX)).unwrap_or(0)
}

/// What a generated case reached, counted so a generator that stops exercising
/// a branch is visible (spec 032 FR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    /// The code and the model accepted.
    Accepted,
    /// The code and the model refused.
    Refused,
    /// An accepted pattern that matched a path.
    AcceptedAndMatched,
    /// A selection whose lists were built.
    SelectedList,
    /// A selection with some path selected.
    SomeSelected,
    /// A selection with some path left out.
    SomeLeftOut,
    /// Two or more include patterns.
    TwoOrMoreIncludes,
    /// A symlink entry.
    SymlinkEntry,
    /// A hardlink entry.
    HardlinkEntry,
    /// A hardlink entry in an accepted run.
    HardlinkEntryAccepted,
    /// A strip rewrite.
    Strip,
    /// A flatten rewrite.
    Flatten,
    /// A pre-existing destination.
    PreExistingDestination,
    /// `RepeatedPaths::Refuse`.
    RepeatsRefuse,
    /// A repeat skipped as a duplicate.
    DuplicateSkip,
    /// A sink directory left out of the comparison (#1490).
    SinkDirOverImplicitParent,
}

impl Reach {
    /// Whether the case was compared (the denominator of the unmodeled share).
    const fn is_compared(self) -> bool {
        matches!(self, Self::Accepted | Self::Refused | Self::SelectedList)
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused => "refused",
            Self::AcceptedAndMatched => "accepted and matched",
            Self::SelectedList => "selected list",
            Self::SomeSelected => "some selected",
            Self::SomeLeftOut => "some left out",
            Self::TwoOrMoreIncludes => "two or more includes",
            Self::SymlinkEntry => "symlink entry",
            Self::HardlinkEntry => "hardlink entry",
            Self::HardlinkEntryAccepted => "hardlink entry, accepted",
            Self::Strip => "strip",
            Self::Flatten => "flatten",
            Self::PreExistingDestination => "pre-existing destination",
            Self::RepeatsRefuse => "repeats refuse",
            Self::DuplicateSkip => "duplicate skip",
            Self::SinkDirOverImplicitParent => {
                "sink: dir entry over an implicit parent not compared (#1490)"
            }
        }
    }
}

/// Counts of what the generator reached and of the cases the model left
/// `unmodeled`, printed at the end of a run (spec 032 FR-009).
#[derive(Default)]
pub struct Tally {
    reached: Mutex<BTreeMap<Reach, u64>>,
    unmodeled: Mutex<BTreeMap<String, u64>>,
}

impl Tally {
    /// Counts one case that reached `what`.
    pub fn count(&self, what: Reach) {
        *self.reached.lock().unwrap().entry(what).or_default() += 1;
    }

    /// Counts one case the model answered `unmodeled` for `why`.
    pub fn count_unmodeled(&self, why: &str) {
        *self
            .unmodeled
            .lock()
            .unwrap()
            .entry(why.to_owned())
            .or_default() += 1;
    }

    /// Prints the counts under the run's header (shown with `--nocapture`).
    pub fn print(&self, op: &str, settings: &Settings) {
        let reached: BTreeMap<&str, u64> = self
            .reached
            .lock()
            .unwrap()
            .iter()
            .map(|(k, n)| (k.name(), *n))
            .collect();
        let unmodeled = format!("{:?}", self.unmodeled.lock().unwrap());
        eprintln!(
            "{}: reached {reached:?}, unmodeled {unmodeled}",
            settings.describe(op)
        );
    }

    /// Fails when more than `limit` of the compared and unmodeled cases were
    /// unmodeled.
    pub fn limit_unmodeled(&self, op: &str, limit: f64) {
        let unmodeled: u64 = self.unmodeled.lock().unwrap().values().sum();
        let total = unmodeled
            + self
                .reached
                .lock()
                .unwrap()
                .iter()
                .filter(|(k, _)| k.is_compared())
                .map(|(_, n)| *n)
                .sum::<u64>();
        #[expect(clippy::cast_precision_loss, reason = "case counts are far below 2^52")]
        let share = if total == 0 {
            0.0
        } else {
            unmodeled as f64 / total as f64
        };
        assert!(
            share <= limit,
            "{op}: {unmodeled} of {total} cases unmodeled ({share:.3}), limit {limit}"
        );
    }
}
