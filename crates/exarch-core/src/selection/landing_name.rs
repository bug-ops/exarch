//! [`LandingName`]: the one type that may carry a landing into a parent vet.
//!
//! It lives in its own module so its field is out of reach of the code in
//! [`super`] that handles raw archive names.

use std::borrow::Cow;
use std::path::Path;

use super::Rewritten;
use crate::types::SafePath;
use crate::types::safe_path::ParentCheck;
use crate::types::safe_path::Unvetted;

/// A landing name the validator produced: relative, with normal components
/// only.
///
/// It can be built only from a name that already passed path validation, or
/// from the rewrite of one, so a consumer needs no re-normalizing and a raw
/// archive name cannot reach it.
#[derive(Debug, Clone)]
pub(crate) struct LandingName<'a>(Cow<'a, Path>);

impl<'a> LandingName<'a> {
    /// The landing of a validated entry.
    pub(crate) fn of<P: ParentCheck>(path: &'a SafePath<P>) -> Self {
        Self(Cow::Borrowed(path.as_path()))
    }

    /// The landing of an entry whose name was normalized but not yet vetted.
    pub(crate) fn of_unvetted<P: ParentCheck>(name: &'a Unvetted<'_, P>) -> Self {
        Self(Cow::Borrowed(name.as_path()))
    }

    /// The landing a selection rewrite of a validated name produced.
    pub(super) fn of_rewritten(rewritten: Rewritten) -> Self {
        Self(Cow::Owned(rewritten.0))
    }

    /// The name as a relative path.
    pub(crate) fn as_path(&self) -> &Path {
        &self.0
    }
}
