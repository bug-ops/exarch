//! Client of the Lean oracle process and the shared proptest settings of
//! `oracle_diff.rs` (spec 032 FR-007, FR-008).
//!
//! The oracle reads one JSON request per line on stdin and answers one line on
//! stdout: `{"ok": ...}` or `{"error": {"kind": ..., "detail": ...}}`.

use std::io::BufRead;
use std::io::BufReader;
use std::io::Write;
use std::process::Child;
use std::process::ChildStdin;
use std::process::ChildStdout;
use std::process::Command;
use std::process::Stdio;
use std::time::SystemTime;

use proptest::test_runner::Config;
use proptest::test_runner::RngSeed;
use serde_json::Value;
use serde_json::json;

const ORACLE_VAR: &str = "FORMAL_ORACLE";
const SEED_VAR: &str = "PROPTEST_RNG_SEED";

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

    /// Sends one request and returns the `ok` payload of the reply.
    ///
    /// # Panics
    ///
    /// On an exit, a non-JSON line or an `error` reply, with the request line.
    pub fn call(&mut self, op: &str, input: &Value) -> Value {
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
        reply.get_mut("ok").map_or_else(
            || panic!("oracle error reply {line:?} for request {request}"),
            Value::take,
        )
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
    pub seed: u64,
    pub cases: u32,
    pub lean: String,
}

impl Settings {
    /// `PROPTEST_RNG_SEED` when set, else a drawn seed; cases from
    /// `PROPTEST_CASES` (the proptest default otherwise).
    pub fn new(oracle: &mut Oracle) -> Self {
        let seed = std::env::var(SEED_VAR)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(draw_seed);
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
