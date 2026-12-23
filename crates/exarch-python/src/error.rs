//! Python exception types for archive extraction errors.

use exarch_core::ArchiveError as CoreError;
use exarch_core::ErrorCode;
use exarch_core::ExtractionReport;
use exarch_core::FfiDetail;
use exarch_core::FfiErrorMessage;
use exarch_core::FfiKind;
use exarch_core::FfiNameCollision;
use exarch_core::FfiOccupiedPath;
use exarch_core::FfiRestore;
use exarch_core::FfiSourceFault;
use exarch_core::IoKind;
use exarch_core::PartialOutcome;
use exarch_core::PolicySetting;
use exarch_core::SubCode;
use exarch_core::TarRefusalKind;
use pyo3::PyTypeInfo;
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::exceptions::PyFileExistsError;
use pyo3::exceptions::PyFileNotFoundError;
use pyo3::exceptions::PyOSError;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::PyDict;
use pyo3::types::PyType;

use crate::warning::extraction_warnings;

// Base exception for all extraction errors
create_exception!(exarch, ArchiveError, PyException);

// Specific exception types
create_exception!(exarch, PathTraversalError, ArchiveError);
create_exception!(exarch, SymlinkEscapeError, ArchiveError);
create_exception!(exarch, HardlinkEscapeError, ArchiveError);
create_exception!(exarch, ZipBombError, ArchiveError);
create_exception!(exarch, InvalidPermissionsError, ArchiveError);
create_exception!(exarch, QuotaExceededError, ArchiveError);
create_exception!(exarch, SecurityViolationError, ArchiveError);
// Subclass of SecurityViolationError: raised when a ZIP archive's structure is
// read differently by different tools. Callers catching the parent still work.
create_exception!(exarch, ZipInconsistencyError, SecurityViolationError);
create_exception!(exarch, UnsupportedFormatError, ArchiveError);
// Subclass of UnsupportedFormatError: raised when the format cannot be
// identified at all (as opposed to being known but unsupported). Callers
// catching the parent still work.
create_exception!(exarch, UnknownFormatError, UnsupportedFormatError);
create_exception!(exarch, InvalidArchiveError, ArchiveError);
create_exception!(exarch, SourceChangedError, ArchiveError);

/// An exception class that derives from [`ArchiveError`] and from a builtin
/// exception, so `except OSError` and `except ValueError` handlers keep
/// working next to `except ArchiveError`.
///
/// `create_exception!` takes one base, so the class is built with
/// `type(name, bases, namespace)` on first use.
struct DualClass {
    name: &'static str,
    builtin: fn(Python<'_>) -> Bound<'_, PyType>,
    /// Attributes an instance may lack, so the class holds `None` for them.
    optional_attrs: &'static [&'static str],
    /// `str(err)` is the core description instead of the builtin's
    /// `[Errno N] strerror: 'filename'`, which cannot name an entry.
    describes_itself: bool,
    class: PyOnceLock<Py<PyType>>,
}

impl DualClass {
    const fn new(
        name: &'static str,
        builtin: fn(Python<'_>) -> Bound<'_, PyType>,
        optional_attrs: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            builtin,
            optional_attrs,
            describes_itself: false,
            class: PyOnceLock::new(),
        }
    }

    const fn describing_itself(mut self) -> Self {
        self.describes_itself = true;
        self
    }

    fn class<'py>(&self, py: Python<'py>) -> PyResult<&Bound<'py, PyType>> {
        self.class
            .get_or_try_init(py, || {
                let namespace = PyDict::new(py);
                namespace.set_item("__module__", "exarch")?;
                if self.describes_itself {
                    namespace.set_item(
                        "__str__",
                        py.eval(
                            c"lambda self: str(self.args[0]) if len(self.args) == 1 else OSError.__str__(self)",
                            None,
                            None,
                        )?,
                    )?;
                }
                // The builtin `OSError` reduce rebuilds from `(errno, strerror,
                // filename)`, which would drop the one-argument description
                // `__str__` relies on; the OS fields travel in the state.
                namespace.set_item(
                    "__reduce__",
                    py.eval(
                        c"lambda self: (type(self), self.args, {**self.__dict__, **{n: getattr(self, n) for n in ('errno', 'strerror', 'filename') if isinstance(self, OSError)}})",
                        None,
                        None,
                    )?,
                )?;
                for attr in self.optional_attrs {
                    namespace.set_item(attr, py.None())?;
                }
                let bases = (py.get_type::<ArchiveError>(), (self.builtin)(py));
                PyType::type_object(py)
                    .call1((self.name, bases, namespace))?
                    .cast_into::<PyType>()
                    .map(Bound::unbind)
                    .map_err(PyErr::from)
            })
            .map(|class| class.bind(py))
    }

    fn error(&self, py: Python<'_>, description: String) -> PyErr {
        self.class(py)
            .and_then(|class| class.call1((description,)))
            .map_or_else(|err| err, PyErr::from_value)
    }
}

static OUTPUT_EXISTS: DualClass = DualClass::new(
    "OutputExistsError",
    PyFileExistsError::type_object,
    &["conflicts", "by"],
)
.describing_itself();
static SOURCE_NOT_FOUND: DualClass =
    DualClass::new("SourceNotFoundError", PyFileNotFoundError::type_object, &[]);
static SOURCE_NOT_ACCESSIBLE: DualClass =
    DualClass::new("SourceNotAccessibleError", PyOSError::type_object, &[]);
static INVALID_CONFIGURATION: DualClass = DualClass::new(
    "InvalidConfigurationError",
    PyValueError::type_object,
    &[
        "setting",
        "unmatched_patterns",
        "protected_path",
        "collision",
    ],
);
static INVALID_COMPRESSION_LEVEL: DualClass = DualClass::new(
    "InvalidCompressionLevelError",
    PyValueError::type_object,
    &[],
);

/// Every dual-base class, in registration order.
static DUAL_CLASSES: [&DualClass; 5] = [
    &OUTPUT_EXISTS,
    &SOURCE_NOT_FOUND,
    &SOURCE_NOT_ACCESSIBLE,
    &INVALID_CONFIGURATION,
    &INVALID_COMPRESSION_LEVEL,
];

/// Builds the Python exception for one error class from its message.
type NewErr = fn(Python<'_>, String) -> PyErr;

fn new_base_error(_py: Python<'_>, description: String) -> PyErr {
    ArchiveError::new_err(description)
}

/// The exception class of each [`ErrorCode`] except `IoError`, which maps to
/// a builtin chosen by the I/O kind.
///
/// `None` only for a code added to the `#[non_exhaustive]` enum after this
/// match was written; `test_every_error_code_has_an_exception_class` rejects
/// that.
fn class_for(code: ErrorCode) -> Option<NewErr> {
    let ctor: NewErr = match code {
        ErrorCode::PathTraversal => |_, d| PathTraversalError::new_err(d),
        ErrorCode::SymlinkEscape => |_, d| SymlinkEscapeError::new_err(d),
        ErrorCode::HardlinkEscape => |_, d| HardlinkEscapeError::new_err(d),
        ErrorCode::ZipBomb => |_, d| ZipBombError::new_err(d),
        ErrorCode::ZipInconsistency => |_, d| ZipInconsistencyError::new_err(d),
        ErrorCode::InvalidPermissions => |_, d| InvalidPermissionsError::new_err(d),
        ErrorCode::QuotaExceeded => |_, d| QuotaExceededError::new_err(d),
        ErrorCode::SecurityViolation => |_, d| SecurityViolationError::new_err(d),
        ErrorCode::InvalidArchive => |_, d| InvalidArchiveError::new_err(d),
        ErrorCode::SourceNotFound => |py, d| SOURCE_NOT_FOUND.error(py, d),
        ErrorCode::SourceNotAccessible => |py, d| SOURCE_NOT_ACCESSIBLE.error(py, d),
        ErrorCode::SourceChanged => |_, d| SourceChangedError::new_err(d),
        ErrorCode::OutputExists => |py, d| OUTPUT_EXISTS.error(py, d),
        ErrorCode::InvalidCompressionLevel => |py, d| INVALID_COMPRESSION_LEVEL.error(py, d),
        ErrorCode::InvalidConfiguration => |py, d| INVALID_CONFIGURATION.error(py, d),
        ErrorCode::UnknownFormat => |_, d| UnknownFormatError::new_err(d),
        ErrorCode::Cancelled => new_base_error,
        _ => return None,
    };
    Some(ctor)
}

/// Converts Rust extraction errors to Python exceptions.
///
/// The exception class, message and attached attributes all come from
/// [`CoreError::into_ffi_message`], so the mapping is written once in
/// `exarch-core`; this function only picks the Python class for each
/// [`FfiKind`] and names the attributes.
///
/// This function is a workaround for Rust's orphan rules, which prevent
/// implementing `From<CoreError> for PyErr` directly.
pub fn convert_error(err: CoreError) -> PyErr {
    let reason = err
        .encryption_refusal()
        .map(exarch_core::EncryptionRefusal::as_str);
    let msg = err.into_ffi_message();
    Python::attach(|py| convert_error_with_py(py, msg, reason))
}

fn convert_error_with_py(
    py: Python<'_>,
    msg: FfiErrorMessage,
    reason: Option<&'static str>,
) -> PyErr {
    let FfiErrorMessage {
        kind,
        description,
        partial,
        source_fault,
        path,
        leftover_path,
        detail,
        raw_os_error,
        ..
    } = msg;
    let code = kind.code();
    let py_err = if let FfiKind::Io(io_kind) = kind {
        let err = io_error(py, io_kind, &description, path.as_deref(), raw_os_error);
        // A builtin `OSError` has no class defaults, so these read `None`
        // only when set.
        for name in ["restore", "backup_path", "leftover_path"] {
            set_none(py, &err, name);
        }
        err
    } else {
        let err = class_for(kind.code()).unwrap_or(new_base_error)(py, description);
        if let Some(fault) = source_fault {
            set_os_error_fields(py, &err, &fault);
        }
        if matches!(kind, FfiKind::SourceChanged) {
            set_attr(py, &err, "path", path.clone());
        }
        if let (Some(errno), Some(filename)) = (errno_name(&kind), path) {
            set_errno_fields(py, &err, errno, &filename);
        }
        set_optional_str(
            py,
            &err,
            "relaxable_by",
            kind.relaxable_by().map(PolicySetting::as_str),
        );
        set_optional_str(py, &err, "sub_code", kind.sub_code().map(SubCode::as_str));
        set_optional_str(
            py,
            &err,
            "tar_refusal",
            kind.tar_refusal().map(TarRefusalKind::as_str),
        );
        set_optional_str(py, &err, "reason", reason);
        set_optional_str(
            py,
            &err,
            "setting",
            kind.setting().map(exarch_core::ConfigSetting::as_str),
        );
        err
    };
    attach_detail(py, &py_err, detail);
    set_attr(py, &py_err, "leftover_path", leftover_path);
    set_optional_str(py, &py_err, "code", Some(code.as_str()));
    if let Some(outcome) = partial {
        attach_partial_with_py(py, &py_err, outcome);
    }
    py_err
}

/// The builtin `OSError` of an I/O failure, carrying its stable `io_kind`.
///
/// `ErrorKind::OutOfMemory` becomes a plain `OSError` instead of the
/// `MemoryError` `PyO3` would pick, so every I/O failure is an `OSError`.
///
/// With a `path` the exception is rebuilt as `cls(errno, description, path)`,
/// which `OSError.__str__` formats as `[Errno N] description: 'path'` and
/// which pickles with `filename`; `errno` is `None` where the cause has no OS
/// code, and the description still carries it.
fn io_error(
    py: Python<'_>,
    kind: std::io::ErrorKind,
    description: &str,
    path: Option<&str>,
    raw_os_error: Option<i32>,
) -> PyErr {
    let err = if kind == std::io::ErrorKind::OutOfMemory {
        PyOSError::new_err(description.to_owned())
    } else {
        PyErr::from(std::io::Error::new(kind, description))
    };
    let err = match path {
        Some(path) => with_os_error_args(py, &err, raw_os_error, description, path),
        None => err,
    };
    set_optional_str(py, &err, "io_kind", Some(IoKind::from(kind).as_str()));
    err
}

/// Rebuilds `err` as an instance of its own class called with
/// `(errno, strerror, filename)`; keeps `err` with `filename` set when the call
/// fails.
fn with_os_error_args(
    py: Python<'_>,
    err: &PyErr,
    raw_os_error: Option<i32>,
    description: &str,
    filename: &str,
) -> PyErr {
    err.get_type(py)
        .call1((raw_os_error, description, filename))
        .map_or_else(
            |_| {
                let kept = err.clone_ref(py);
                set_attr(py, &kept, "filename", Some(filename));
                kept
            },
            PyErr::from_value,
        )
}

/// The `errno` name of a refusal that is also a builtin `OSError`
/// (`FileNotFoundError`, `FileExistsError`).
const fn errno_name(kind: &FfiKind) -> Option<&'static str> {
    match kind {
        FfiKind::SourceNotFound => Some("ENOENT"),
        FfiKind::OutputExists => Some("EEXIST"),
        _ => None,
    }
}

/// Two creation sources that map to one entry name.
///
/// # Attributes
///
/// * `name` - The entry name both sources map to
/// * `first` - The first source, redacted like an exception message
/// * `second` - The second source, redacted like an exception message
#[pyclass(name = "NameCollision", frozen, module = "exarch")]
pub struct PyNameCollision {
    #[pyo3(get)]
    name: String,
    #[pyo3(get)]
    first: String,
    #[pyo3(get)]
    second: String,
}

#[pymethods]
impl PyNameCollision {
    // Exists so a pickled `InvalidConfigurationError` revives its `collision`.
    #[new]
    const fn new(name: String, first: String, second: String) -> Self {
        Self {
            name,
            first,
            second,
        }
    }

    fn __reduce__<'py>(&self, py: Python<'py>) -> (Bound<'py, PyType>, (String, String, String)) {
        (
            py.get_type::<Self>(),
            (self.name.clone(), self.first.clone(), self.second.clone()),
        )
    }

    fn __repr__(&self) -> String {
        format!(
            "NameCollision(name={:?}, first={:?}, second={:?})",
            self.name, self.first, self.second
        )
    }
}

/// An archive-relative path that stopped an extraction because the destination
/// already holds something there.
///
/// # Attributes
///
/// * `path` - The archive-relative path, as the archive spells it
/// * `occupant` - `"file"`, `"directory"` or `"symlink"`; `None` when the
///   occupant vanished before the refusal probed it
/// * `role` - `"landing"` when `path` is where the refused entry lands,
///   `"parent"` when a non-directory above that place blocked the entry
#[pyclass(name = "OccupiedPath", frozen, module = "exarch")]
pub struct PyOccupiedPath {
    #[pyo3(get)]
    path: String,
    #[pyo3(get)]
    occupant: Option<String>,
    #[pyo3(get)]
    role: String,
}

#[pymethods]
impl PyOccupiedPath {
    // Exists so a pickled `OutputExistsError` (multiprocessing) revives its
    // `conflicts`.
    #[new]
    #[pyo3(signature = (path, occupant=None, role="landing"))]
    fn new(path: String, occupant: Option<String>, role: &str) -> Self {
        Self {
            path,
            occupant,
            role: role.to_owned(),
        }
    }

    fn __reduce__<'py>(
        &self,
        py: Python<'py>,
    ) -> (Bound<'py, PyType>, (String, Option<String>, String)) {
        (
            py.get_type::<Self>(),
            (self.path.clone(), self.occupant.clone(), self.role.clone()),
        )
    }

    fn __repr__(&self) -> String {
        let occupant = self
            .occupant
            .as_ref()
            .map_or_else(|| "None".to_owned(), |kind| format!("{kind:?}"));
        format!(
            "OccupiedPath(path={:?}, occupant={occupant}, role={:?})",
            self.path, self.role
        )
    }
}

impl From<FfiOccupiedPath> for PyOccupiedPath {
    fn from(conflict: FfiOccupiedPath) -> Self {
        Self {
            path: conflict.path,
            occupant: conflict.occupant.map(|kind| kind.as_str().to_owned()),
            role: conflict.role.as_str().to_owned(),
        }
    }
}

/// Attaches the structured data of an error under the attribute names of the
/// exception class that documents them.
///
/// Exhaustive over [`FfiDetail`]: a new detail does not compile until it is
/// named here.
fn attach_detail(py: Python<'_>, err: &PyErr, detail: FfiDetail) {
    match detail {
        FfiDetail::None => {}
        FfiDetail::ExistingSymlink { by } => set_optional_str(py, err, "by", Some(by.as_str())),
        FfiDetail::Occupied { conflicts, by } => {
            let conflicts: Vec<PyOccupiedPath> = conflicts
                .into_vec()
                .into_iter()
                .map(PyOccupiedPath::from)
                .collect();
            set_attr(py, err, "conflicts", Some(conflicts));
            set_optional_str(py, err, "by", Some(by.as_str()));
        }
        FfiDetail::Replace(restore) => {
            set_optional_str(py, err, "restore", Some(restore.kind().as_str()));
            if let FfiRestore::Failed { backup_path } = restore {
                set_attr(py, err, "backup_path", Some(backup_path));
            }
        }
        FfiDetail::ProtectedPath(path) => {
            set_optional_str(py, err, "protected_path", Some(path.as_str()));
        }
        FfiDetail::NameCollision(FfiNameCollision {
            name,
            first,
            second,
            ..
        }) => set_attr(
            py,
            err,
            "collision",
            Some(PyNameCollision {
                name,
                first,
                second,
            }),
        ),
        FfiDetail::UnmatchedInclude { patterns } => {
            set_attr(py, err, "unmatched_patterns", Some(patterns.into_vec()));
        }
        FfiDetail::NonUtf8EntryPath { path } => {
            set_attr(py, err, "non_utf8_entry_path", Some(path));
        }
        FfiDetail::Destination { step } => set_optional_str(py, err, "step", Some(step.as_str())),
    }
}

/// Sets `errno`, `strerror` and `filename` the way `open()` fills them for the
/// same failure.
fn set_errno_fields(py: Python<'_>, err: &PyErr, errno: &str, filename: &str) {
    let fill = || -> PyResult<()> {
        let errno: i32 = py.import("errno")?.getattr(errno)?.extract()?;
        let strerror = py.import("os")?.call_method1("strerror", (errno,))?;
        let value = err.value(py);
        value.setattr("errno", errno)?;
        value.setattr("strerror", strerror)?;
        value.setattr("filename", filename)
    };
    // Best-effort, like the other attributes: the exception is raised
    // either way.
    let _ = fill();
}

/// Sets `name` on the exception when `value` is present.
fn set_attr<'py, T: IntoPyObject<'py>>(py: Python<'py>, err: &PyErr, name: &str, value: Option<T>) {
    if let Some(value) = value {
        // setattr failures are silenced to preserve the `PyErr` signature.
        let _ = err.value(py).setattr(name, value);
    }
}

/// Sets `name` to `None` on an exception whose class has no default for it.
fn set_none(py: Python<'_>, err: &PyErr, name: &str) {
    // setattr failures are silenced to preserve the `PyErr` signature.
    let _ = err.value(py).setattr(name, py.None());
}

/// Sets `name` on the exception when `value` is present; otherwise the class
/// default (`None`) stays visible.
fn set_optional_str(py: Python<'_>, err: &PyErr, name: &str, value: Option<&'static str>) {
    if let Some(value) = value {
        // setattr failures are silenced to preserve the `PyErr` signature.
        let _ = err.value(py).setattr(name, value);
    }
}

/// Sets `errno`, `strerror` and `filename` of an `OSError`-based exception from
/// an unreadable creation source, so `str(err)` names the file and the OS
/// error.
fn set_os_error_fields(py: Python<'_>, err: &PyErr, fault: &FfiSourceFault) {
    let value = err.value(py);
    // setattr failures are silenced to preserve the `PyErr` signature.
    if let Some(errno) = fault.raw_os_error {
        let _ = value.setattr("errno", errno);
    }
    let _ = value.setattr("strerror", fault.text.as_str());
    let _ = value.setattr("filename", fault.name.as_str());
}

/// Attaches `writes`, and while the writes remain on disk the report counters
/// (#210, #508), to the concrete exception of a partial extraction.
pub fn attach_partial(err: &PyErr, outcome: PartialOutcome) {
    Python::attach(|py| attach_partial_with_py(py, err, outcome));
}

fn attach_partial_with_py(py: Python<'_>, err: &PyErr, outcome: PartialOutcome) {
    let exc_value = err.value(py);
    // setattr failures are silenced to preserve the `PyErr` signature; the
    // workspace forbids unwrap/expect outside tests.
    let _ = exc_value.setattr("writes", outcome.writes().as_str());
    if let PartialOutcome::Kept(report) = outcome {
        attach_extraction_report(exc_value, &report);
    }
}

/// Attaches what a finished or interrupted extraction wrote that is still on
/// disk: `files_extracted`, `bytes_written`, `files_skipped`, `skipped` and
/// `warnings`. Best-effort, like every attribute set on an exception.
pub fn attach_extraction_report(exc: &Bound<'_, PyAny>, report: &ExtractionReport) {
    let _ = exc.setattr("files_extracted", report.files_extracted);
    let _ = exc.setattr("bytes_written", report.bytes_written);
    let _ = exc.setattr("files_skipped", report.files_skipped());
    let _ = exc.setattr(
        "skipped",
        crate::report::PySkips::from(report.skipped.clone()),
    );
    if let Ok(warnings) = extraction_warnings(exc.py(), &report.warnings) {
        let _ = exc.setattr("warnings", warnings);
    }
}

/// Registers all exception types with the Python module.
pub fn register_exceptions(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyNameCollision>()?;
    m.add_class::<PyOccupiedPath>()?;
    crate::warning::register_revivers(m)?;
    let base = m.py().get_type::<ArchiveError>();
    base.setattr("leftover_path", m.py().None())?;
    m.add("ArchiveError", base)?;
    m.add(
        "PathTraversalError",
        m.py().get_type::<PathTraversalError>(),
    )?;
    m.add(
        "SymlinkEscapeError",
        m.py().get_type::<SymlinkEscapeError>(),
    )?;
    m.add(
        "HardlinkEscapeError",
        m.py().get_type::<HardlinkEscapeError>(),
    )?;
    m.add("ZipBombError", m.py().get_type::<ZipBombError>())?;
    m.add(
        "InvalidPermissionsError",
        m.py().get_type::<InvalidPermissionsError>(),
    )?;
    m.add(
        "QuotaExceededError",
        m.py().get_type::<QuotaExceededError>(),
    )?;
    let security_violation = m.py().get_type::<SecurityViolationError>();
    security_violation.setattr("relaxable_by", m.py().None())?;
    m.add(
        "ZipInconsistencyError",
        m.py().get_type::<ZipInconsistencyError>(),
    )?;
    m.add(
        "UnsupportedFormatError",
        m.py().get_type::<UnsupportedFormatError>(),
    )?;
    m.add(
        "UnknownFormatError",
        m.py().get_type::<UnknownFormatError>(),
    )?;
    security_violation.setattr("sub_code", m.py().None())?;
    security_violation.setattr("reason", m.py().None())?;
    security_violation.setattr("by", m.py().None())?;
    m.add("SecurityViolationError", security_violation)?;
    let invalid_archive = m.py().get_type::<InvalidArchiveError>();
    invalid_archive.setattr("sub_code", m.py().None())?;
    invalid_archive.setattr("tar_refusal", m.py().None())?;
    invalid_archive.setattr("non_utf8_entry_path", m.py().None())?;
    m.add("InvalidArchiveError", invalid_archive)?;
    m.add(
        "SourceChangedError",
        m.py().get_type::<SourceChangedError>(),
    )?;
    for dual in DUAL_CLASSES {
        m.add(dual.name, dual.class(m.py())?)?;
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::uninlined_format_args,
    reason = "test assertions use positional format arguments"
)]
mod tests {
    use super::*;

    fn skipped(count: usize) -> exarch_core::Skips {
        let mut skips = exarch_core::Skips::default();
        for i in 0..count {
            let skip = exarch_core::Skip::new(exarch_core::SkipKind::Duplicate, format!("f{i}"));
            assert!(skips.record(skip).is_ok());
        }
        skips
    }

    #[test]
    fn test_every_error_code_has_an_exception_class() {
        for &code in ErrorCode::ALL {
            assert_eq!(
                class_for(code).is_none(),
                code == ErrorCode::IoError,
                "{code:?}"
            );
        }
    }

    /// One core error per dual-base class, with the builtin it must also be.
    fn dual_cases() -> Vec<(CoreError, &'static DualClass, &'static str)> {
        vec![
            (
                CoreError::OutputExists {
                    path: std::path::PathBuf::from("out.tar"),
                },
                &OUTPUT_EXISTS,
                "OUTPUT_EXISTS",
            ),
            (
                CoreError::SourceNotFound {
                    path: std::path::PathBuf::from("src"),
                },
                &SOURCE_NOT_FOUND,
                "SOURCE_NOT_FOUND",
            ),
            (
                CoreError::SourceNotAccessible {
                    path: std::path::PathBuf::from("src"),
                    error: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                },
                &SOURCE_NOT_ACCESSIBLE,
                "SOURCE_NOT_ACCESSIBLE",
            ),
            (
                CoreError::InvalidConfiguration {
                    setting: exarch_core::ConfigSetting::MaxBytes,
                    problem: exarch_core::ConfigProblem::Zero,
                },
                &INVALID_CONFIGURATION,
                "INVALID_CONFIGURATION",
            ),
            (
                CoreError::InvalidCompressionLevel {
                    level: exarch_core::RequestedLevel::Integer(99),
                },
                &INVALID_COMPRESSION_LEVEL,
                "INVALID_COMPRESSION_LEVEL",
            ),
        ]
    }

    #[test]
    fn test_dual_classes_are_raised_with_code_and_both_bases() {
        pyo3::Python::initialize();
        for (err, dual, code) in dual_cases() {
            let py_err = convert_error(err);
            Python::attach(|py| {
                let class = dual.class(py).expect("class builds");
                assert!(py_err.matches(py, class).unwrap(), "{}", dual.name);
                assert!(
                    py_err.is_instance_of::<ArchiveError>(py),
                    "{} must derive from ArchiveError",
                    dual.name
                );
                let builtin = (dual.builtin)(py);
                assert!(py_err.matches(py, &builtin).unwrap(), "{}", dual.name);
                let raised: String = py_err
                    .value(py)
                    .getattr("code")
                    .expect("code missing")
                    .extract()
                    .expect("code not str");
                assert_eq!(raised, code);
            });
        }
    }

    #[test]
    fn test_every_dual_class_has_a_case() {
        assert_eq!(dual_cases().len(), DUAL_CLASSES.len());
    }

    #[test]
    fn test_io_error_carries_code() {
        pyo3::Python::initialize();
        let py_err = convert_error(CoreError::Io(std::io::Error::from(
            std::io::ErrorKind::NotFound,
        )));
        Python::attach(|py| {
            let raised: String = py_err
                .value(py)
                .getattr("code")
                .expect("code missing")
                .extract()
                .expect("code not str");
            assert_eq!(raised, "IO_ERROR");
        });
    }

    #[test]
    fn test_destination_not_accessible_names_the_destination_in_filename() {
        pyo3::Python::initialize();
        let py_err = convert_error(CoreError::DestinationNotAccessible {
            path: std::path::PathBuf::from("file.txt/sub"),
            step: exarch_core::DestinationStep::Resolve,
            error: std::io::Error::from(std::io::ErrorKind::NotADirectory),
        });
        Python::attach(|py| {
            let value = py_err.value(py);
            let filename: String = value
                .getattr("filename")
                .expect("filename missing")
                .extract()
                .expect("filename not str");
            assert!(filename.ends_with("sub"), "{filename}");
            let code: String = value
                .getattr("code")
                .expect("code missing")
                .extract()
                .expect("code not str");
            assert_eq!(code, "IO_ERROR");
        });
    }

    use exarch_core::Compressed;
    use exarch_core::PartialWrites;
    use exarch_core::QuotaResource as CoreQuotaResource;
    use exarch_core::Restore;
    use exarch_core::Uncompressed;
    use exarch_core::sanitize_path_for_error;
    use std::path::PathBuf;

    /// Asserts the full attacker-supplied path is present in both debug and
    /// release builds — `PathTraversal` carries an archive-relative,
    /// attacker-authored path and is never redacted (see #462).
    #[test]
    fn test_path_traversal_conversion() {
        let err = CoreError::PathTraversal {
            path: PathBuf::from("../etc/passwd"),
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("path traversal"),
            "Expected 'path traversal' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("../etc/passwd"),
            "Expected path in error message, got: {}",
            err_str
        );
    }

    /// Asserts the full path is present in both debug and release builds —
    /// `SymlinkEscape` carries an archive-relative, attacker-authored path
    /// and is never redacted (see #462).
    #[test]
    fn test_symlink_escape_conversion() {
        let err = CoreError::SymlinkEscape {
            path: PathBuf::from("/etc/passwd"),
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("symlink target outside"),
            "Expected 'symlink target outside' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("/etc/passwd"),
            "Expected path in error message, got: {}",
            err_str
        );
    }

    /// Asserts the full path is present in both debug and release builds —
    /// `HardlinkEscape` carries an archive-relative, attacker-authored path
    /// and is never redacted (see #462).
    #[test]
    fn test_hardlink_escape_conversion() {
        let err = CoreError::HardlinkEscape {
            path: PathBuf::from("/etc/shadow"),
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("hardlink target outside"),
            "Expected 'hardlink target outside' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("/etc/shadow"),
            "Expected path in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_zip_bomb_conversion() {
        let err = CoreError::ZipBomb(exarch_core::ZipBombDetails::new(
            exarch_core::ZipBombScope::Entry,
            Compressed(1000),
            Uncompressed(1_000_000),
        ));
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("zip bomb"),
            "Expected 'zip bomb' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("1000"),
            "Expected compression ratio in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_zip_inconsistency_conversion() {
        let err = CoreError::ZipInconsistency(exarch_core::ZipInconsistency::OverlappingEntries);
        let py_err = convert_error(err);
        assert!(
            py_err.to_string().contains("overlap"),
            "Expected the finding in the error message, got: {py_err}"
        );
    }

    #[test]
    fn test_zip_bomb_unbounded_conversion() {
        let err = CoreError::ZipBomb(exarch_core::ZipBombDetails::new(
            exarch_core::ZipBombScope::Entry,
            Compressed(0),
            Uncompressed(10),
        ));
        let msg = convert_error(err).to_string();
        assert!(msg.contains("ratio: unbounded"), "got: {msg}");
    }

    #[test]
    fn test_invalid_permissions_conversion() {
        let err = CoreError::InvalidPermissions {
            path: PathBuf::from("malicious.sh"),
            mode: exarch_core::RawMode::new(0o777),
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("invalid permissions"),
            "Expected 'invalid permissions' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("777"),
            "Expected permissions mode in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("malicious.sh"),
            "Expected filename in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_quota_exceeded_file_count_conversion() {
        let err = CoreError::QuotaExceeded {
            resource: CoreQuotaResource::FileCount {
                current: 11,
                max: 10,
            },
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("quota exceeded"),
            "Expected 'quota exceeded' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("file count"),
            "Expected 'file count' in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_quota_exceeded_total_size_conversion() {
        let err = CoreError::QuotaExceeded {
            resource: CoreQuotaResource::TotalSize {
                current: 1_000_000,
                max: 500_000,
            },
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("quota exceeded"),
            "Expected 'quota exceeded' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("total size"),
            "Expected 'total size' in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_quota_exceeded_file_size_conversion() {
        let err = CoreError::QuotaExceeded {
            resource: CoreQuotaResource::FileSize {
                size: 100_000_000,
                max: 50_000_000,
            },
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("quota exceeded"),
            "Expected 'quota exceeded' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("single file size"),
            "Expected 'single file size' in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_quota_exceeded_integer_overflow_conversion() {
        let err = CoreError::QuotaExceeded {
            resource: CoreQuotaResource::IntegerOverflow,
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("quota exceeded"),
            "Expected 'quota exceeded' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("integer overflow"),
            "Expected 'integer overflow' in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_security_violation_conversion() {
        let err = CoreError::from(exarch_core::Violation::Encrypted {
            reason: exarch_core::EncryptionRefusal::PasswordRequired,
            name: Some("test violation".into()),
        });
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("security policy"),
            "Expected 'security policy' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("test violation"),
            "Expected reason in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_unknown_format_conversion() {
        let err = CoreError::UnknownFormat {
            path: PathBuf::from("archive.rar"),
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("cannot determine archive format"),
            "Expected 'cannot determine archive format' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("archive.rar"),
            "Expected path in error message, got: {}",
            err_str
        );
        // UnknownFormatError must be the concrete type
        Python::attach(|py| {
            assert!(
                py_err.is_instance_of::<UnknownFormatError>(py),
                "expected UnknownFormatError, got: {}",
                py_err
            );
            // Must also be catchable as UnsupportedFormatError (subclass)
            assert!(
                py_err.is_instance_of::<UnsupportedFormatError>(py),
                "expected UnsupportedFormatError (parent), got: {}",
                py_err
            );
        });
    }

    #[test]
    fn test_source_changed_carries_the_path() {
        let py_err = convert_error(CoreError::SourceChanged {
            path: PathBuf::from("src/a.txt"),
        });
        Python::attach(|py| {
            assert!(py_err.is_instance_of::<SourceChangedError>(py));
        });
        assert!(
            attr_str(&py_err, "path").is_some_and(|path| path.ends_with("a.txt")),
            "{py_err}"
        );
        assert_eq!(attr_str(&py_err, "code").as_deref(), Some("SOURCE_CHANGED"));
    }

    #[test]
    fn test_invalid_archive_conversion() {
        let err = CoreError::from(exarch_core::Malformation::EntryNameUnreadable {
            index: None,
            detail: "corrupted header".into(),
        });
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("invalid archive"),
            "Expected 'invalid archive' in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("corrupted header"),
            "Expected reason in error message, got: {}",
            err_str
        );
    }

    /// Asserts the original custom message is present, which only holds
    /// under `debug_assertions` (see `sanitize_io_error_for_error`).
    #[test]
    #[cfg(debug_assertions)]
    fn test_io_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let err = CoreError::Io(io_err);
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("file not found"),
            "Expected 'file not found' in error message, got: {}",
            err_str
        );
    }

    /// Regression test for #453 follow-up: in release builds, a
    /// host-derived path variant must be reduced to the filename, not leak
    /// the full host path. The redaction primitives themselves are tested
    /// directly in `exarch-core`'s redaction module; this exercises the
    /// binding's end-to-end `convert_error` path.
    #[test]
    #[cfg(not(debug_assertions))]
    fn test_source_not_found_strips_directory_in_release() {
        let err = CoreError::SourceNotFound {
            path: PathBuf::from("/srv/internal/app/x.txt"),
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("x.txt"),
            "Expected filename in error message, got: {}",
            err_str
        );
        assert!(
            !err_str.contains("/srv/internal"),
            "Expected host directory to be redacted, got: {}",
            err_str
        );
    }

    /// Regression test for #462: `PathTraversal`, `SymlinkEscape`, and
    /// `HardlinkEscape` carry archive-relative, attacker-authored paths and
    /// must keep the full path even in release builds, unlike genuinely
    /// host-derived path variants (see the test above).
    #[test]
    #[cfg(not(debug_assertions))]
    fn test_attacker_path_variants_not_redacted_in_release() {
        let nested = PathBuf::from("nested/dir/../../etc/passwd");
        let variants = [
            CoreError::PathTraversal {
                path: nested.clone(),
            },
            CoreError::SymlinkEscape {
                path: nested.clone(),
            },
            CoreError::HardlinkEscape { path: nested },
        ];
        for err in variants {
            let err_str = convert_error(err).to_string();
            assert!(
                err_str.contains("nested/dir/../../etc/passwd"),
                "Expected full archive-relative path to survive redaction, got: {}",
                err_str
            );
        }
    }

    /// Regression test for #453 follow-up: `CoreError::Io` carries free-form
    /// messages that can embed a host path. In release builds the message must
    /// be reduced to the `ErrorKind` description so no such path can leak
    /// through it.
    #[test]
    #[cfg(not(debug_assertions))]
    fn test_io_error_conversion_redacts_message_in_release() {
        let io_err = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "directory is not writable: /srv/internal/app/private-output",
        );
        let err = CoreError::Io(io_err);
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            !err_str.contains("/srv/internal/app"),
            "Expected host path to be redacted, got: {}",
            err_str
        );
        assert!(
            err_str.contains("permission denied"),
            "Expected ErrorKind description in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_source_not_found_conversion() {
        pyo3::Python::initialize();
        let err = CoreError::SourceNotFound {
            path: PathBuf::from("missing_source.tar.gz"),
        };
        let py_err = convert_error(err);
        let err_str = py_err.to_string();
        assert!(
            err_str.contains("No such file or directory"),
            "Expected the errno text in error message, got: {}",
            err_str
        );
        assert!(
            err_str.contains("missing_source.tar.gz"),
            "Expected filename in error message, got: {}",
            err_str
        );
    }

    #[test]
    fn test_register_exceptions_adds_all_types() {
        pyo3::Python::initialize();
        Python::attach(|py| {
            let module = PyModule::new(py, "test_module").expect("Failed to create test module");
            register_exceptions(&module.as_borrowed()).expect("Failed to register exceptions");

            // Verify all exception types are registered
            assert!(
                module.getattr("ArchiveError").is_ok(),
                "ArchiveError not registered"
            );
            assert!(
                module.getattr("PathTraversalError").is_ok(),
                "PathTraversalError not registered"
            );
            assert!(
                module.getattr("SymlinkEscapeError").is_ok(),
                "SymlinkEscapeError not registered"
            );
            assert!(
                module.getattr("HardlinkEscapeError").is_ok(),
                "HardlinkEscapeError not registered"
            );
            assert!(
                module.getattr("ZipBombError").is_ok(),
                "ZipBombError not registered"
            );
            assert!(
                module.getattr("InvalidPermissionsError").is_ok(),
                "InvalidPermissionsError not registered"
            );
            assert!(
                module.getattr("QuotaExceededError").is_ok(),
                "QuotaExceededError not registered"
            );
            assert!(
                module.getattr("SecurityViolationError").is_ok(),
                "SecurityViolationError not registered"
            );
            assert!(
                module.getattr("ZipInconsistencyError").is_ok(),
                "ZipInconsistencyError not registered"
            );
            assert!(
                module.getattr("UnsupportedFormatError").is_ok(),
                "UnsupportedFormatError not registered"
            );
            assert!(
                module.getattr("UnknownFormatError").is_ok(),
                "UnknownFormatError not registered"
            );
            assert!(
                module.getattr("InvalidArchiveError").is_ok(),
                "InvalidArchiveError not registered"
            );
        });
    }

    /// Regression test for #251 + #210: `convert_error` must surface the
    /// specific exception type from the inner source and attach
    /// `files_extracted` and `bytes_written` attributes for the
    /// partial-extraction report.
    #[test]
    fn test_partial_extraction_preserves_specific_type_with_report() {
        use exarch_core::ExtractionReport;
        use exarch_core::QuotaResource;

        let report = {
            let mut r = ExtractionReport::new();
            r.files_extracted = 3;
            r.bytes_written = 1024;
            r
        };
        let source = CoreError::QuotaExceeded {
            resource: QuotaResource::FileCount { current: 4, max: 3 },
        };
        let err = CoreError::PartialExtraction(exarch_core::Partial::new(
            source,
            report,
            PartialWrites::Kept,
        ));

        let py_err = convert_error(err);
        Python::attach(|py| {
            // Must be the specific concrete type.
            assert!(
                py_err.is_instance_of::<QuotaExceededError>(py),
                "expected QuotaExceededError, got: {}",
                py_err
            );
            // Report attributes must be present on the concrete exception.
            let exc_value = py_err.value(py);
            let files: u64 = exc_value
                .getattr("files_extracted")
                .expect("files_extracted missing")
                .extract()
                .expect("files_extracted not u64");
            let bytes: u64 = exc_value
                .getattr("bytes_written")
                .expect("bytes_written missing")
                .extract()
                .expect("bytes_written not u64");
            assert_eq!(files, 3);
            assert_eq!(bytes, 1024);
        });
    }

    /// Regression test for #508: `convert_error` must also attach
    /// `files_skipped` and `warnings` from the partial-extraction report,
    /// alongside the pre-existing `files_extracted`/`bytes_written`. Uses a
    /// skip-only report (`files_extracted: 0, bytes_written: 0`) matching
    /// #505's original trigger — a failure that skipped entries without
    /// extracting anything — and a typed warning, so the test documents why
    /// the fix exists, not just that the fields are forwarded.
    #[test]
    fn test_partial_extraction_includes_files_skipped_and_warnings() {
        use exarch_core::ExtractionReport;
        use exarch_core::QuotaResource;

        let report = {
            let mut r = ExtractionReport::new();
            r.files_extracted = 0;
            r.bytes_written = 0;
            r.skipped = skipped(2);
            r.warnings = vec![exarch_core::ExtractionWarning::AntiItemsSkipped { count: 2 }];
            r
        };
        let source = CoreError::QuotaExceeded {
            resource: QuotaResource::FileCount { current: 4, max: 3 },
        };
        let err = CoreError::PartialExtraction(exarch_core::Partial::new(
            source,
            report,
            PartialWrites::Kept,
        ));

        let py_err = convert_error(err);
        Python::attach(|py| {
            let exc_value = py_err.value(py);
            let files_skipped: usize = exc_value
                .getattr("files_skipped")
                .expect("files_skipped missing")
                .extract()
                .expect("files_skipped not usize");
            let warnings = exc_value.getattr("warnings").expect("warnings missing");
            assert_eq!(files_skipped, 2);
            assert_eq!(warnings.len().expect("a list"), 1);
            let warning = warnings.get_item(0).expect("one warning");
            let (kind, message, count): (String, String, u64) = (
                warning.getattr("kind").unwrap().extract().unwrap(),
                warning.getattr("message").unwrap().extract().unwrap(),
                warning.getattr("count").unwrap().extract().unwrap(),
            );
            assert_eq!(kind, "anti_items_skipped");
            assert_eq!(
                message,
                "skipped 2 7z anti-items (deletion markers are not applied)"
            );
            assert_eq!(count, 2);
        });
    }

    /// Regression test for #747: a rolled-back atomic run attaches `writes`
    /// but none of the counters that would read as files left on disk.
    #[test]
    fn test_partial_extraction_rolled_back_omits_counters() {
        use exarch_core::ExtractionReport;

        let report = {
            let mut r = ExtractionReport::new();
            r.files_extracted = 2;
            r.bytes_written = 2;
            r
        };
        let err = CoreError::PartialExtraction(exarch_core::Partial::new(
            CoreError::SymlinkEscape {
                path: PathBuf::from("ln"),
            },
            report,
            PartialWrites::RolledBack,
        ));

        let py_err = convert_error(err);
        Python::attach(|py| {
            assert!(py_err.is_instance_of::<SymlinkEscapeError>(py));
            let exc_value = py_err.value(py);
            let writes: String = exc_value
                .getattr("writes")
                .expect("writes missing")
                .extract()
                .expect("writes not str");
            assert_eq!(writes, "rolled_back");
            for attr in [
                "files_extracted",
                "bytes_written",
                "files_skipped",
                "warnings",
            ] {
                assert!(
                    exc_value.getattr(attr).is_err(),
                    "{attr} must be absent after rollback"
                );
            }
        });
    }

    #[test]
    fn test_partial_extraction_kept_attaches_writes() {
        let err = CoreError::PartialExtraction(exarch_core::Partial::new(
            CoreError::SymlinkEscape {
                path: PathBuf::from("ln"),
            },
            exarch_core::ExtractionReport::default(),
            PartialWrites::Kept,
        ));

        let py_err = convert_error(err);
        Python::attach(|py| {
            let writes: String = py_err
                .value(py)
                .getattr("writes")
                .expect("writes missing")
                .extract()
                .expect("writes not str");
            assert_eq!(writes, "kept");
        });
    }

    // Regression tests for #251: security error variants must surface their
    // specific type and carry the #210 report attributes.
    //
    // Helper that verifies the given `py_err` from a PartialExtraction is
    // the expected specific type and has the expected report attributes.
    fn assert_partial_extraction_report<T: pyo3::PyTypeInfo>(
        py_err: &PyErr,
        expected_files: usize,
        expected_bytes: u64,
    ) {
        Python::attach(|py| {
            assert!(
                py_err.is_instance_of::<T>(py),
                "expected specific error type, got: {}",
                py_err
            );
            let exc_value = py_err.value(py);
            let files: usize = exc_value
                .getattr("files_extracted")
                .expect("files_extracted missing")
                .extract()
                .expect("files_extracted extraction failed");
            let bytes: u64 = exc_value
                .getattr("bytes_written")
                .expect("bytes_written missing")
                .extract()
                .expect("bytes_written extraction failed");
            assert_eq!(files, expected_files, "files_extracted mismatch");
            assert_eq!(bytes, expected_bytes, "bytes_written mismatch");
        });
    }

    #[test]
    fn test_partial_extraction_symlink_escape_preserves_type_and_report() {
        use exarch_core::ExtractionReport;

        let report = {
            let mut r = ExtractionReport::new();
            r.files_extracted = 2;
            r.bytes_written = 512;
            r
        };
        let source = CoreError::SymlinkEscape {
            path: PathBuf::from("/etc/passwd"),
        };
        let err = CoreError::PartialExtraction(exarch_core::Partial::new(
            source,
            report,
            PartialWrites::Kept,
        ));

        let py_err = convert_error(err);
        assert_partial_extraction_report::<SymlinkEscapeError>(&py_err, 2, 512);
    }

    #[test]
    fn test_partial_extraction_hardlink_escape_preserves_type_and_report() {
        use exarch_core::ExtractionReport;

        let report = {
            let mut r = ExtractionReport::new();
            r.files_extracted = 2;
            r.bytes_written = 512;
            r
        };
        let source = CoreError::HardlinkEscape {
            path: PathBuf::from("/etc/shadow"),
        };
        let err = CoreError::PartialExtraction(exarch_core::Partial::new(
            source,
            report,
            PartialWrites::Kept,
        ));

        let py_err = convert_error(err);
        assert_partial_extraction_report::<HardlinkEscapeError>(&py_err, 2, 512);
    }

    #[test]
    fn test_partial_extraction_security_violation_preserves_type_and_report() {
        use exarch_core::ExtractionReport;

        let report = {
            let mut r = ExtractionReport::new();
            r.files_extracted = 2;
            r.bytes_written = 512;
            r
        };
        let source = CoreError::from(exarch_core::Violation::Encrypted {
            reason: exarch_core::EncryptionRefusal::PasswordRequired,
            name: None,
        });
        let err = CoreError::PartialExtraction(exarch_core::Partial::new(
            source,
            report,
            PartialWrites::Kept,
        ));

        let py_err = convert_error(err);
        assert_partial_extraction_report::<SecurityViolationError>(&py_err, 2, 512);
    }

    fn attr_str(err: &PyErr, name: &str) -> Option<String> {
        Python::attach(|py| {
            err.value(py)
                .getattr(name)
                .ok()
                .and_then(|value| value.extract().ok())
        })
    }

    #[test]
    fn test_io_error_carries_io_kind_and_out_of_memory_is_an_oserror() {
        pyo3::Python::initialize();
        for (kind, expected) in [
            (std::io::ErrorKind::PermissionDenied, "PermissionDenied"),
            (std::io::ErrorKind::StorageFull, "StorageFull"),
            (std::io::ErrorKind::OutOfMemory, "OutOfMemory"),
        ] {
            let py_err = convert_error(CoreError::Io(std::io::Error::from(kind)));
            Python::attach(|py| {
                assert!(
                    py_err.is_instance_of::<PyOSError>(py),
                    "{kind:?} must be an OSError"
                );
            });
            assert_eq!(attr_str(&py_err, "io_kind").as_deref(), Some(expected));
            assert_eq!(attr_str(&py_err, "code").as_deref(), Some("IO_ERROR"));
        }
    }

    #[test]
    fn test_source_not_found_and_output_exists_carry_os_error_fields() {
        pyo3::Python::initialize();
        let cases = [
            (
                CoreError::SourceNotFound {
                    path: PathBuf::from("dir/nothere"),
                },
                2_i32,
            ),
            (
                CoreError::OutputExists {
                    path: PathBuf::from("dir/ex.tar"),
                },
                17,
            ),
        ];
        for (err, errno) in cases {
            let filename = err.redacted_path();
            let py_err = convert_error(err);
            Python::attach(|py| {
                let value = py_err.value(py);
                let raised: i32 = value.getattr("errno").unwrap().extract().unwrap();
                assert_eq!(raised, errno);
                let name: String = value.getattr("filename").unwrap().extract().unwrap();
                assert_eq!(Some(name), filename);
                let strerror: String = value.getattr("strerror").unwrap().extract().unwrap();
                assert!(!strerror.is_empty());
            });
        }
    }

    fn occupied(
        path: &str,
        occupant: Option<exarch_core::PathOccupant>,
    ) -> exarch_core::OccupiedPath {
        exarch_core::OccupiedPath::new(PathBuf::from(path), occupant)
    }

    #[test]
    fn test_destination_occupied_names_its_conflicts() {
        pyo3::Python::initialize();
        let err = CoreError::DestinationOccupied {
            destination: Some(PathBuf::from("/srv/out")),
            conflicts: exarch_core::OccupiedPaths::from_vec(vec![
                occupied("a/b.txt", Some(exarch_core::PathOccupant::File)),
                occupied("gone", None),
            ])
            .unwrap(),
            by: exarch_core::OccupiedBy::Existing,
        };
        let py_err = convert_error(err);
        Python::attach(|py| {
            let class = OUTPUT_EXISTS.class(py).unwrap();
            assert!(py_err.matches(py, class).unwrap());
            let conflicts = py_err.value(py).getattr("conflicts").unwrap();
            let seen: Vec<(String, Option<String>)> = (0..2)
                .map(|i| {
                    let conflict = conflicts.get_item(i).unwrap();
                    (
                        conflict.getattr("path").unwrap().extract().unwrap(),
                        conflict.getattr("occupant").unwrap().extract().unwrap(),
                    )
                })
                .collect();
            assert_eq!(
                seen,
                vec![
                    ("a/b.txt".to_owned(), Some("file".to_owned())),
                    ("gone".to_owned(), None),
                ]
            );
        });
        assert_eq!(attr_str(&py_err, "code").as_deref(), Some("OUTPUT_EXISTS"));
        assert_eq!(attr_str(&py_err, "by").as_deref(), Some("existing"));
    }

    #[test]
    fn test_every_occupant_kind_reaches_the_conflict_as_its_name() {
        pyo3::Python::initialize();
        for &kind in exarch_core::PathOccupant::ALL {
            let py_err = convert_error(CoreError::DestinationOccupied {
                destination: None,
                conflicts: exarch_core::OccupiedPaths::from_vec(vec![occupied("a", Some(kind))])
                    .unwrap(),
                by: exarch_core::OccupiedBy::Existing,
            });
            Python::attach(|py| {
                let conflicts = py_err.value(py).getattr("conflicts").unwrap();
                let first = conflicts.get_item(0).unwrap();
                let name: String = first.getattr("occupant").unwrap().extract().unwrap();
                assert_eq!(name, kind.as_str());
            });
        }
    }

    #[test]
    fn test_occupied_path_repr_names_every_field() {
        let conflict = PyOccupiedPath {
            path: "d".to_owned(),
            occupant: Some("directory".to_owned()),
            role: "parent".to_owned(),
        };
        assert_eq!(
            conflict.__repr__(),
            "OccupiedPath(path=\"d\", occupant=\"directory\", role=\"parent\")"
        );
    }

    #[test]
    fn test_destination_occupied_reports_who_made_the_occupant() {
        use exarch_core::OccupiedBy;

        pyo3::Python::initialize();
        for &by in OccupiedBy::ALL {
            let py_err = convert_error(CoreError::DestinationOccupied {
                destination: None,
                conflicts: exarch_core::OccupiedPaths::from_vec(vec![occupied(
                    "a",
                    Some(exarch_core::PathOccupant::File),
                )])
                .unwrap(),
                by,
            });
            assert_eq!(attr_str(&py_err, "by").as_deref(), Some(by.as_str()));
            assert_eq!(attr_str(&py_err, "filename"), None);
        }
    }

    #[test]
    fn test_replacing_a_symlink_reports_who_made_it() {
        pyo3::Python::initialize();
        for &by in exarch_core::OccupiedBy::ALL {
            let py_err = convert_error(CoreError::from(exarch_core::Violation::ReplacesSymlink {
                rel: "l".into(),
                by,
            }));
            Python::attach(|py| {
                assert!(
                    py_err
                        .matches(py, py.get_type::<SecurityViolationError>())
                        .unwrap()
                );
            });
            assert_eq!(attr_str(&py_err, "by").as_deref(), Some(by.as_str()));
        }
    }

    #[test]
    fn test_other_security_violations_keep_by_none() {
        pyo3::Python::initialize();
        let py_err = convert_error(CoreError::from(exarch_core::Violation::LinksNotAllowed(
            exarch_core::LinkKind::Symlink,
        )));
        assert_eq!(attr_str(&py_err, "by"), None);
    }

    #[test]
    fn test_non_utf8_entry_path_is_attached() {
        pyo3::Python::initialize();
        let err = CoreError::from(exarch_core::Malformation::EntryPathNotUtf8 {
            path: PathBuf::from("a/b.txt"),
        });
        let py_err = convert_error(err);
        assert_eq!(
            attr_str(&py_err, "non_utf8_entry_path").as_deref(),
            Some("a/b.txt")
        );
    }

    #[test]
    fn test_replace_failed_reports_restore_and_backup() {
        use exarch_core::ReplaceFailure;

        pyo3::Python::initialize();
        let failure = ReplaceFailure::new(
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            Restore::Failed {
                backup: PathBuf::from("dir/.backup"),
                error: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            },
            None,
        );
        let py_err = convert_error(CoreError::ReplaceFailed(failure));

        Python::attach(|py| assert!(py_err.is_instance_of::<PyOSError>(py)));
        assert_eq!(
            attr_str(&py_err, "io_kind").as_deref(),
            Some("PermissionDenied")
        );
        assert_eq!(attr_str(&py_err, "restore").as_deref(), Some("failed"));
        assert_eq!(
            attr_str(&py_err, "backup_path"),
            Some(sanitize_path_for_error(std::path::Path::new("dir/.backup")))
        );
        assert_eq!(attr_str(&py_err, "leftover_path"), None);
    }

    #[test]
    fn test_output_reservation_left_names_the_file() {
        pyo3::Python::initialize();
        let err = CoreError::OutputReservationLeft {
            path: PathBuf::from("out/archive.tar"),
            error: std::io::Error::from(std::io::ErrorKind::StorageFull),
        };
        let expected = err.redacted_path();
        let py_err = convert_error(err);

        assert_eq!(attr_str(&py_err, "filename"), expected);
        assert_eq!(attr_str(&py_err, "io_kind").as_deref(), Some("StorageFull"));
    }
}
