//! Keeps a handle to each file written without owner read, so that a later
//! hardlink to it can still copy it.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::io::Seek;

use super::file_identity::FileIdentity;
use super::file_identity::IdentityKey;
use crate::security::permissions::CreateMode;

/// The most files a run keeps open. A hardlink to a later one fails to open it.
const MAX_KEPT_TARGETS: usize = 64;

/// Whether the owner of a file of `mode` cannot open it for reading.
pub(crate) fn lacks_owner_read(mode: Option<CreateMode>) -> bool {
    mode.is_some_and(|mode| mode.sanitized().as_u32() & 0o400 == 0)
}

/// The handles a run keeps, by the file each is open on. A kept handle holds
/// its inode, so the identity is never taken over by another file.
#[derive(Debug, Default)]
pub(crate) struct KeptTargets(RefCell<Option<HashMap<IdentityKey, File>>>);

impl KeptTargets {
    /// Starts keeping; until then [`Self::keep`] does nothing.
    pub(crate) fn enable(&self) {
        self.0.borrow_mut().get_or_insert_default();
    }

    /// Keeps a duplicate of `file`, created for reading and writing, when its
    /// `mode` would refuse to open it again. A handle that cannot be
    /// duplicated is not kept.
    pub(crate) fn keep(&self, file: &File, mode: Option<CreateMode>) {
        let mut kept = self.0.borrow_mut();
        let Some(kept) = kept.as_mut() else {
            return;
        };
        if kept.len() < MAX_KEPT_TARGETS
            && lacks_owner_read(mode)
            && let Some(key) = FileIdentity::of_file(file).key()
            && let Ok(duplicate) = file.try_clone()
        {
            kept.insert(key, duplicate);
        }
    }

    /// The kept file of `identity`, to be read from its start; `None` when
    /// none is kept. Only one such handle is read at a time, as they share
    /// their position.
    pub(crate) fn reopen(&self, identity: FileIdentity) -> Option<io::Result<File>> {
        let kept = self.0.borrow();
        let file = kept.as_ref()?.get(&identity.key()?)?;
        Some(file.try_clone().and_then(|mut file| {
            file.rewind()?;
            Ok(file)
        }))
    }
}
