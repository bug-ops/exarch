//! Where an extraction writes.
//!
//! An in-place run is told a directory by path and opens it itself. A staged
//! run is handed the staging directory it created: on Unix the descriptor it
//! verified, so the extraction never resolves the staging name again, and the
//! ledger of what the run creates, which the rollback reads after the
//! extraction ended.

use std::cell::OnceCell;
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;

use super::run_record::RecordBudget;
use super::run_record::RunRecord;
use crate::mark::MarkRun;
use crate::staging::CreatedDirs;

/// A staging directory an extraction writes into, with the record of what it
/// creates there.
///
/// Made only by the staging layer, from the directory it created and verified.
#[derive(Debug)]
pub(crate) struct StagedOutput {
    path: PathBuf,
    destination: PathBuf,
    #[cfg(unix)]
    root: std::fs::File,
    ledger: Rc<RunRecord>,
}

impl StagedOutput {
    /// The staging directory behind `root`, logically at `path`, built for the
    /// extraction to `destination`.
    #[cfg(unix)]
    pub(crate) const fn new(
        path: PathBuf,
        destination: PathBuf,
        root: std::fs::File,
        ledger: Rc<RunRecord>,
    ) -> Self {
        Self {
            path,
            destination,
            root,
            ledger,
        }
    }

    /// The staging directory at `path`, which has no descriptor to pin, built
    /// for the extraction to `destination`.
    #[cfg(not(unix))]
    pub(crate) const fn new(path: PathBuf, destination: PathBuf, ledger: Rc<RunRecord>) -> Self {
        Self {
            path,
            destination,
            ledger,
        }
    }

    /// The staging directory's logical path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The destination the caller asked to extract to, which a failure of the
    /// run names instead of the internal staging path.
    pub(crate) fn destination(&self) -> &Path {
        &self.destination
    }

    /// The descriptor of the staging directory itself.
    #[cfg(unix)]
    pub(crate) const fn root(&self) -> &std::fs::File {
        &self.root
    }

    /// What the run creates in the directory is recorded here.
    pub(crate) fn ledger(&self) -> Rc<RunRecord> {
        Rc::clone(&self.ledger)
    }
}

/// Where an extraction writes: a directory named by path or a staging
/// directory.
#[derive(Debug, Clone, Copy)]
pub(super) enum Place<'a> {
    /// A directory named by path, created if absent and opened by the run.
    Path(&'a Path),
    /// A staging directory pinned by the staging layer.
    Staged(&'a StagedOutput),
}

/// The directory an extraction writes into, with the mark the files it
/// creates are to carry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OutputRoot<'a> {
    place: Place<'a>,
    mark: Option<&'a Rc<MarkRun>>,
    budget: RecordBudget,
    created: Option<&'a OnceCell<CreatedDirs>>,
}

impl<'a> OutputRoot<'a> {
    const fn at(place: Place<'a>) -> Self {
        Self {
            place,
            mark: None,
            budget: RecordBudget::Full,
            created: None,
        }
    }

    /// The same directory, whose run hands `made` the directories it creates
    /// on the way to a destination named by path.
    pub(crate) const fn recording_created(self, made: &'a OnceCell<CreatedDirs>) -> Self {
        Self {
            created: Some(made),
            ..self
        }
    }

    /// Hands `made` to the caller that asked for it; a run opens its
    /// destination once.
    pub(super) fn keep_created(&self, made: CreatedDirs) {
        if let Some(slot) = self.created {
            slot.get_or_init(|| made);
        }
    }

    /// The same directory, whose run record keeps `budget`. A staged run keeps
    /// the ledger the staging layer made, whatever the budget.
    pub(crate) const fn with_record_budget(self, budget: RecordBudget) -> Self {
        Self { budget, ..self }
    }

    pub(super) const fn record_budget(&self) -> RecordBudget {
        self.budget
    }

    /// The same directory, whose files carry the mark of `mark`; `None` marks
    /// nothing.
    pub(crate) const fn with_mark(self, mark: Option<&'a Rc<MarkRun>>) -> Self {
        Self { mark, ..self }
    }

    pub(super) const fn place(&self) -> Place<'a> {
        self.place
    }

    pub(super) fn mark(&self) -> Option<Rc<MarkRun>> {
        self.mark.map(Rc::clone)
    }
}

impl<'a> From<&'a Path> for OutputRoot<'a> {
    fn from(path: &'a Path) -> Self {
        Self::at(Place::Path(path))
    }
}

impl<'a> From<&'a PathBuf> for OutputRoot<'a> {
    fn from(path: &'a PathBuf) -> Self {
        Self::at(Place::Path(path))
    }
}

impl<'a> From<&'a StagedOutput> for OutputRoot<'a> {
    fn from(staged: &'a StagedOutput) -> Self {
        Self::at(Place::Staged(staged))
    }
}
