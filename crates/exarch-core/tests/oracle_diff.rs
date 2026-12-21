//! Differential test of `exarch-core` against the executable Lean model in
//! `formal/` (spec 032, issue #1442). Every test but one is ignored: they need
//! the oracle binary built by `lake build` in `formal/`, named by
//! `FORMAL_ORACLE` (no default path; a default would reach outside the
//! package). The exception, `known_divergences_still_hold`, needs no oracle
//! and runs by default, so that fixing a divergence the model excludes fails
//! CI until the exclusion is removed (spec 032 FR-006).
//!
//! ```text
//! (cd formal && lake build --wfail)
//! FORMAL_ORACLE=$PWD/formal/.lake/build/bin/oracle \
//!   cargo test -p exarch-core --test oracle_diff -- --ignored --nocapture
//! ```
//!
//! `PROPTEST_CASES` and `PROPTEST_RNG_SEED` select the case count and seed;
//! without a seed one is drawn and printed. Failure persistence is off: the
//! regression lists below are the only memory of past failures.
//!
//! Compared operations:
//!
//! - `pattern`: refusal at construction, `Display` and `matches` of
//!   `EntryPattern` (spec 023).
//! - `select`: the include and exclude lists as the combined `PatternList`
//!   judges entries of an in-memory manifest (spec 022 FR-006, 023 FR-105).
//! - `run`: one TAR extraction (Linux, links allowed) against the model's
//!   accept/refuse, refused class and entry, skip counts and resulting tree,
//!   through host extraction, the in-memory sink, `list` and `verify` (spec
//!   022, 030, 019, 020). The sink, `list` and `verify` are compared only with
//!   an empty destination; `list` dispositions only under
//!   `ExistingFiles::Refuse`; `verify` by containment of the named refusal.
//!
//! The model answers `unmodeled` where the spec has not decided a point
//! (spec 032 FR-005); each operation here has a committed limit on that share
//! (FR-009), which is 0 for `pattern` and `select` and `RUN_UNMODELED_LIMIT`
//! for `run`.

#![cfg(unix)]
#![expect(clippy::disallowed_methods, reason = "test fixture setup")]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test helpers"
)]

#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod link_views;
mod oracle_run;
mod oracle_support;
#[expect(dead_code, reason = "helpers are used by only some test binaries")]
mod sink_support;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;

use exarch_core::ArchiveEntry;
use exarch_core::ArchiveError;
use exarch_core::ArchiveManifest;
use exarch_core::ArchiveType;
use exarch_core::ConfigProblem;
use exarch_core::ConfigSetting;
use exarch_core::Disposition;
use exarch_core::EntryPattern;
use exarch_core::EntrySelection;
use exarch_core::ManifestEntryKind;
use exarch_core::PatternRefusal;
use exarch_core::SecurityConfig;
use exarch_core::SkipKind;
use oracle_support::Oracle;
use oracle_support::Reach;
use oracle_support::Settings;
use oracle_support::Tally;
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use proptest::test_runner::TestRunner;
use serde_json::Value;
use serde_json::json;

fn os_path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

fn byte_array(bytes: &[u8]) -> Value {
    json!(bytes)
}

fn strings_as_bytes(texts: &[String]) -> Value {
    Value::Array(texts.iter().map(|t| byte_array(t.as_bytes())).collect())
}

fn paths_json(paths: &[Vec<u8>]) -> Value {
    Value::Array(paths.iter().map(|p| byte_array(p)).collect())
}

fn bytes_of(value: &Value) -> Vec<u8> {
    value
        .as_array()
        .expect("a byte array")
        .iter()
        .map(|b| u8::try_from(b.as_u64().expect("a byte")).expect("a byte"))
        .collect()
}

fn flags_of(value: &Value) -> Vec<bool> {
    value
        .as_array()
        .expect("a flag array")
        .iter()
        .map(|b| b.as_bool().expect("a flag"))
        .collect()
}

fn tokens_of(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("a token array")
        .iter()
        .map(|t| t.as_str().expect("a token").to_owned())
        .collect()
}

fn refusal_of(error: ArchiveError) -> PatternRefusal {
    match error {
        ArchiveError::InvalidConfiguration {
            problem: ConfigProblem::PatternRefused { reason, .. },
            ..
        } => reason,
        other => panic!("a pattern refusal was expected, got {other}"),
    }
}

/// Runs `check` over regression `cases` first, then over generated cases.
fn differ<T: std::fmt::Debug + Clone>(
    op: &'static str,
    oracle: &Mutex<Oracle>,
    settings: &Settings,
    strategy: impl Strategy<Value = T>,
    regressions: &[T],
    check: impl Fn(&mut Oracle, &T) -> Result<(), String>,
) {
    let fail =
        |case: &T, why: &str| format!("{}\nwhy: {why}\ninput: {case:#?}", settings.describe(op));
    for case in regressions {
        let outcome = check(&mut oracle.lock().unwrap(), case);
        if let Err(why) = outcome {
            panic!("regression: {}", fail(case, &why));
        }
    }
    let mut runner = TestRunner::new(settings.config());
    runner
        .run(&strategy, |case| {
            check(&mut oracle.lock().unwrap(), &case)
                .map_err(|why| TestCaseError::fail(fail(&case, &why)))
        })
        .unwrap_or_else(|e| panic!("{e}"));
}

// ---------------------------------------------------------------- pattern

/// One `pattern` case: pattern text and the paths it is tried against.
#[derive(Debug, Clone)]
struct PatternCase {
    text: String,
    paths: Vec<Vec<u8>>,
}

enum PatternOutcome {
    Refused(PatternRefusal),
    Accepted {
        display: Vec<u8>,
        matches: Vec<bool>,
    },
}

fn code_pattern(case: &PatternCase) -> PatternOutcome {
    match EntryPattern::try_from(case.text.as_str()) {
        Err(error) => PatternOutcome::Refused(refusal_of(error)),
        Ok(pattern) => PatternOutcome::Accepted {
            display: pattern.to_string().into_bytes(),
            matches: case
                .paths
                .iter()
                .map(|p| pattern.matches(os_path(p)))
                .collect(),
        },
    }
}

fn check_pattern(oracle: &mut Oracle, tally: &Tally, case: &PatternCase) -> Result<(), String> {
    let model = oracle.call(
        "pattern",
        &json!({ "text": byte_array(case.text.as_bytes()), "paths": paths_json(&case.paths) }),
    );
    let code = code_pattern(case);
    match (&code, model.get("refusals")) {
        (PatternOutcome::Refused(reason), Some(set)) => {
            tally.count(Reach::Refused);
            let set = tokens_of(set);
            if set.iter().any(|t| t == reason.as_str()) {
                Ok(())
            } else {
                Err(format!(
                    "code refuses {reason:?}, model allows only {set:?}"
                ))
            }
        }
        (PatternOutcome::Accepted { display, matches }, None) => {
            tally.count(Reach::Accepted);
            if matches.iter().any(|m| *m) {
                tally.count(Reach::AcceptedAndMatched);
            }
            let model_display = bytes_of(&model["display"]);
            let model_matches = flags_of(&model["matches"]);
            if *display != model_display {
                Err(format!(
                    "display: code {:?}, model {:?}",
                    String::from_utf8_lossy(display),
                    String::from_utf8_lossy(&model_display)
                ))
            } else if *matches != model_matches {
                Err(format!(
                    "matches: code {matches:?}, model {model_matches:?}"
                ))
            } else {
                Ok(())
            }
        }
        (PatternOutcome::Refused(reason), None) => Err(format!(
            "code refuses {reason:?}, model accepts with display {:?}",
            String::from_utf8_lossy(&bytes_of(&model["display"]))
        )),
        (PatternOutcome::Accepted { display, .. }, Some(set)) => Err(format!(
            "code accepts as {:?}, model refuses {:?}",
            String::from_utf8_lossy(display),
            tokens_of(set)
        )),
    }
}

const PATTERN_SEGMENTS: &[&str] = &[
    "a", "b", "c", "ab", "abc", "*", "?", "**", "a*", "*b", "a?c", "[a-c]", "[ab]", "[-a]", "[a-]",
    "[]a]", "[*]",
];

const RAW_CHARS: &[char] = &[
    'a', 'b', '.', '/', '\\', '*', '?', '[', ']', '-', '!', '^', '{', '}', ',', ':', ' ', '\t',
    '\u{a0}', '\u{3000}', '\u{2003}', '\u{85}', '\u{200b}', '\0', 'é', '0', '9', 'Z',
];

const SPECIAL_PATTERNS: &[&str] = &["***", "a**b", "[a-c-e]", "[c-", "c/.", "C:x"];

const PATH_COMPONENTS: &[&[u8]] = &[
    b"a",
    b"b",
    b"c",
    b"ab",
    b"a.x",
    b".",
    b"..",
    b"",
    "é".as_bytes(),
    &[0xFF],
    b"*",
    b"\\",
];

fn structured_pattern() -> impl Strategy<Value = String> {
    let prefix = prop_oneof![
        17 => Just(""),
        2 => Just("./"),
        1 => Just("/"),
        1 => Just("!"),
    ];
    let suffix = prop_oneof![4 => Just(""), 1 => Just("/")];
    (
        prefix,
        prop::collection::vec(prop::sample::select(PATTERN_SEGMENTS), 1..=4),
        suffix,
    )
        .prop_map(|(prefix, segments, suffix)| format!("{prefix}{}{suffix}", segments.join("/")))
}

fn raw_pattern() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(RAW_CHARS), 0..=12)
        .prop_map(|chars| chars.into_iter().collect())
}

fn pattern_text() -> impl Strategy<Value = String> {
    prop_oneof![
        6 => structured_pattern(),
        4 => raw_pattern(),
        1 => Just("a".repeat(256)),
        1 => prop::sample::select(SPECIAL_PATTERNS).prop_map(str::to_owned),
    ]
}

/// A path built from the literal parts of `text`, so that a pattern with
/// wildcards has a chance to match something.
fn instantiate(text: &str, picks: &[u8], extend: bool) -> Vec<u8> {
    let pick = |i: usize| picks.get(i % picks.len().max(1)).copied().unwrap_or(0);
    let mut out = Vec::new();
    let mut chars = text.chars().enumerate();
    while let Some((i, c)) = chars.next() {
        match c {
            '*' | '?' => out.push(b'a' + pick(i)),
            '[' => {
                out.push(b'a');
                for (_, skipped) in chars.by_ref() {
                    if skipped == ']' {
                        break;
                    }
                }
            }
            '\\' => out.push(b'/'),
            other => out.extend_from_slice(other.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    if extend {
        out.extend_from_slice(b"/x");
    }
    out
}

fn random_path() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::bool::weighted(0.1),
        prop::collection::vec(prop::sample::select(PATH_COMPONENTS), 0..=4),
        prop::bool::weighted(0.2),
    )
        .prop_map(|(rooted, components, trailing)| {
            let mut path = Vec::new();
            if rooted {
                path.push(b'/');
            }
            path.extend_from_slice(&components.join(&b'/'));
            if trailing {
                path.push(b'/');
            }
            path
        })
}

fn pattern_case() -> impl Strategy<Value = PatternCase> {
    pattern_text().prop_flat_map(|text| {
        let derived_text = text.clone();
        let derived = (prop::collection::vec(0u8..3, 8), prop::bool::weighted(0.3))
            .prop_map(move |(picks, extend)| instantiate(&derived_text, &picks, extend));
        let paths = prop::collection::vec(prop_oneof![1 => derived, 1 => random_path()], 1..=6);
        paths.prop_map(move |paths| PatternCase {
            text: text.clone(),
            paths,
        })
    })
}

const REGRESSION_PATHS: &[&str] = &[
    "a",
    "a/b",
    "b",
    "c",
    "c/x",
    "x/a",
    "a/x/b",
    "b/a",
    "secret.key",
    "]",
    "src/c/two.rs",
    "a:b",
    "!x",
    "**",
    "x1y",
    "x.y",
    "a.b",
    "ab",
    "a/c",
    "a/b/c",
];

/// Shapes behind #1439 to #1441 and the edge rows of spec 023 section 6.
fn pattern_regressions() -> Vec<PatternCase> {
    let blanks = ['\u{a0}', '\u{3000}', '\u{2003}', '\u{85}', ' '];
    let listed = [
        "{a,b}",
        "{a}",
        "!x",
        "**/!x",
        "./!x",
        "a**b",
        "***",
        "C:x",
        "./C:x",
        "**/C:x",
        "x/C:y",
        "ab:c",
        "a:b",
        "\\*",
        "x[.-9]y",
        "x[+-0]y",
        "[--0]",
        "[*-0]",
        "[]-a]",
        "[z-a]",
        "[]a]",
        "]",
        "c/.",
        "c/",
        "[a-c-e]",
        "[a-b-\u{2003}b",
        "[c-",
        "src/[a-",
        "[a\\b]",
        "a[!x]b",
        "a[^x]b",
        "[é]",
        "[[:alpha:]]",
        "**/ x",
        "a/b /",
        ".",
        "./",
        "",
        "/",
        "*",
        "**",
        "./**",
        "**/**",
        "src/**",
        "src/*/two.rs",
        "src/**/*.rs",
        "src/c/t?o.rs",
        "[a-c]*",
        "target/",
        "./build",
        "build\\",
        "build/**",
        "x",
        "./x",
        "a,b",
    ];
    let padded = blanks
        .into_iter()
        .flat_map(|blank| [format!("secret.key{blank}"), format!("{blank}secret.key")]);
    let texts = listed
        .iter()
        .map(|s| (*s).to_owned())
        .chain(padded)
        .chain(["a".repeat(256)]);
    let paths: Vec<Vec<u8>> = REGRESSION_PATHS
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    texts
        .map(|text| PatternCase {
            text,
            paths: paths.clone(),
        })
        .collect()
}

#[test]
#[ignore = "needs the Lean oracle: set FORMAL_ORACLE (see the module docs)"]
fn pattern_agrees_with_the_model() {
    let mut oracle = Oracle::start();
    let settings = Settings::new(&mut oracle);
    let oracle = Mutex::new(oracle);
    let tally = Tally::default();
    differ(
        "pattern",
        &oracle,
        &settings,
        pattern_case(),
        &pattern_regressions(),
        |oracle, case| check_pattern(oracle, &tally, case),
    );
    tally.print("pattern", &settings);
    tally.limit_unmodeled("pattern", 0.0);
}

// ----------------------------------------------------------------- select

/// One `select` case: pattern texts for both lists and entry paths.
#[derive(Debug, Clone)]
struct SelectCase {
    include: Vec<String>,
    exclude: Vec<String>,
    paths: Vec<Vec<u8>>,
}

enum SelectOutcome {
    Refused(Vec<(&'static str, usize, PatternRefusal)>),
    Selected(Vec<bool>),
}

fn parse_list(
    list: &'static str,
    setting: ConfigSetting,
    texts: &[String],
    refused: &mut Vec<(&'static str, usize, PatternRefusal)>,
) -> Vec<EntryPattern> {
    let mut accepted = Vec::new();
    for (index, text) in texts.iter().enumerate() {
        match EntryPattern::parse_for(setting, text) {
            Ok(pattern) => accepted.push(pattern),
            Err(error) => refused.push((list, index, refusal_of(error))),
        }
    }
    accepted
}

fn code_select(case: &SelectCase) -> Result<SelectOutcome, String> {
    let mut refused = Vec::new();
    let include = parse_list(
        "include",
        ConfigSetting::EntryInclude,
        &case.include,
        &mut refused,
    );
    let exclude = parse_list(
        "exclude",
        ConfigSetting::EntryExclude,
        &case.exclude,
        &mut refused,
    );
    if !refused.is_empty() {
        return Ok(SelectOutcome::Refused(refused));
    }
    let selection = EntrySelection::default()
        .with_include_list(include)
        .with_exclude_list(exclude);
    let mut manifest = ArchiveManifest::with_selection(ArchiveType::Tar, selection);
    for path in &case.paths {
        let entry = ArchiveEntry::new(
            PathBuf::from(OsStr::from_bytes(path)),
            ManifestEntryKind::Directory,
        );
        manifest
            .add_entry(entry)
            .map_err(|e| format!("add_entry: {e}"))?;
    }
    manifest
        .dispositions(&SecurityConfig::default())
        .map(|(entry, disposition)| match disposition {
            Disposition::Extract(_) => Ok(true),
            Disposition::Skip(SkipKind::NotSelected) => Ok(false),
            other => Err(format!(
                "{}: unexpected disposition {other:?}",
                entry.path.display()
            )),
        })
        .collect::<Result<_, _>>()
        .map(SelectOutcome::Selected)
}

fn model_refusals(set: &Value) -> Vec<(String, usize, Vec<String>)> {
    set.as_array()
        .expect("a refusal list")
        .iter()
        .map(|item| {
            (
                item["list"].as_str().expect("a list name").to_owned(),
                usize::try_from(item["index"].as_u64().expect("an index")).expect("an index"),
                tokens_of(&item["reasons"]),
            )
        })
        .collect()
}

fn check_select(oracle: &mut Oracle, tally: &Tally, case: &SelectCase) -> Result<(), String> {
    let model = oracle.call(
        "select",
        &json!({
            "include": strings_as_bytes(&case.include),
            "exclude": strings_as_bytes(&case.exclude),
            "paths": paths_json(&case.paths),
        }),
    );
    match (code_select(case)?, model.get("refused")) {
        (SelectOutcome::Refused(code), Some(set)) => {
            tally.count(Reach::Refused);
            let model = model_refusals(set);
            let code_keys: Vec<_> = code.iter().map(|(l, i, _)| ((*l).to_owned(), *i)).collect();
            let model_keys: Vec<_> = model.iter().map(|(l, i, _)| (l.clone(), *i)).collect();
            if code_keys != model_keys {
                return Err(format!(
                    "refused patterns: code {code_keys:?}, model {model_keys:?}"
                ));
            }
            for ((list, index, reason), (_, _, allowed)) in code.iter().zip(&model) {
                if !allowed.iter().any(|t| t == reason.as_str()) {
                    return Err(format!(
                        "{list}[{index}]: code refuses {reason:?}, model allows only {allowed:?}"
                    ));
                }
            }
            Ok(())
        }
        (SelectOutcome::Selected(code), None) => {
            tally.count(Reach::SelectedList);
            if code.iter().any(|s| *s) {
                tally.count(Reach::SomeSelected);
            }
            if code.iter().any(|s| !*s) {
                tally.count(Reach::SomeLeftOut);
            }
            let model = flags_of(&model["selected"]);
            if code == model {
                Ok(())
            } else {
                Err(format!("selected: code {code:?}, model {model:?}"))
            }
        }
        (SelectOutcome::Refused(code), None) => Err(format!(
            "code refuses {code:?}, model selects {:?}",
            model["selected"]
        )),
        (SelectOutcome::Selected(code), Some(set)) => Err(format!(
            "code selects {code:?}, model refuses {:?}",
            model_refusals(set)
        )),
    }
}

fn select_pattern() -> impl Strategy<Value = String> {
    prop_oneof![19 => structured_pattern(), 1 => raw_pattern()]
}

fn select_path() -> impl Strategy<Value = Vec<u8>> {
    const COMPONENTS: &[&str] = &["a", "b", "c", "ab", "a.x", "é"];
    prop::collection::vec(prop::sample::select(COMPONENTS), 1..=3)
        .prop_map(|components| components.join("/").into_bytes())
}

fn select_case() -> impl Strategy<Value = SelectCase> {
    (
        prop::collection::vec(select_pattern(), 0..=3),
        prop::collection::vec(select_pattern(), 0..=2),
        prop::collection::btree_set(select_path(), 1..=8),
    )
        .prop_map(|(include, exclude, paths)| SelectCase {
            include,
            exclude,
            paths: paths.into_iter().collect(),
        })
}

fn select_regression(include: &[&str], exclude: &[&str], paths: &[&str]) -> SelectCase {
    let owned = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect();
    SelectCase {
        include: owned(include),
        exclude: owned(exclude),
        paths: paths.iter().map(|p| p.as_bytes().to_vec()).collect(),
    }
}

/// Exclude wins (spec 022 FR-006), the child, deep and flatten shapes of
/// #1439, and refusals in either list.
fn select_regressions() -> Vec<SelectCase> {
    let tree = ["a", "a/b", "b", "a/b/c", "c"];
    vec![
        select_regression(&[], &[], &tree),
        select_regression(&["a"], &["a/b"], &tree),
        select_regression(&["a"], &["a"], &tree),
        select_regression(&[], &["a"], &tree),
        select_regression(&[], &["b"], &tree),
        select_regression(&["a", "c/*", "[ab]"], &[], &tree),
        select_regression(&["**/b"], &["a/**"], &tree),
        select_regression(&["{a,b}"], &[], &tree),
        select_regression(&["a"], &["{a}", "[c-"], &tree),
        select_regression(&["a**b", "!x"], &["c"], &tree),
    ]
}

#[test]
#[ignore = "needs the Lean oracle: set FORMAL_ORACLE (see the module docs)"]
fn select_agrees_with_the_model() {
    let mut oracle = Oracle::start();
    let settings = Settings::new(&mut oracle);
    let oracle = Mutex::new(oracle);
    let tally = Tally::default();
    differ(
        "select",
        &oracle,
        &settings,
        select_case(),
        &select_regressions(),
        |oracle, case| check_select(oracle, &tally, case),
    );
    tally.print("select", &settings);
    tally.limit_unmodeled("select", 0.0);
}

// -------------------------------------------------------------------- run

/// Largest share of generated `run` cases the model may leave `unmodeled`
/// (spec 032 FR-009). The measured share is about 0.08 (see the tally); the
/// limit leaves room for the binomial spread of the default 256 cases (about
/// 3 standard deviations) without letting a generator that drifts off target
/// pass: above 0.15 fix the generator or the model, not this limit.
const RUN_UNMODELED_LIMIT: f64 = 0.15;

/// A fix of #1487 must remove its exclusion from the model in the same
/// change (spec 032 FR-006): while the code still accepts the shape, the
/// model's `unmodeled` answer stands; once it refuses, this test fails.
#[test]
fn known_divergences_still_hold() {
    for divergence in oracle_run::known_divergences() {
        assert!(
            divergence.holds(),
            "{} no longer diverges: remove its `unmodeled` answer from formal/Exarch/Model/Run.lean and from `known_divergences`",
            divergence.label
        );
    }
}

#[test]
#[ignore = "needs the Lean oracle: set FORMAL_ORACLE (see the module docs)"]
fn run_agrees_with_the_model() {
    let mut oracle = Oracle::start();
    let settings = Settings::new(&mut oracle);
    let oracle = Mutex::new(oracle);
    let tally = Tally::default();
    for (case, reason) in oracle_run::open_issue_shapes() {
        let answered = oracle_run::model_unmodeled(&mut oracle.lock().unwrap(), &case);
        assert_eq!(answered.as_deref(), Some(reason), "{case:#?}");
    }
    for case in oracle_run::regressions() {
        let answered = oracle_run::model_unmodeled(&mut oracle.lock().unwrap(), &case);
        assert_eq!(
            answered, None,
            "a regression the model leaves unmodeled compares nothing; list it among the open-issue shapes: {case:#?}"
        );
    }
    differ(
        "run",
        &oracle,
        &settings,
        oracle_run::run_case(),
        &oracle_run::regressions(),
        |oracle, case| oracle_run::check(oracle, &tally, case),
    );
    tally.print("run", &settings);
    tally.limit_unmodeled("run", RUN_UNMODELED_LIMIT);
}
