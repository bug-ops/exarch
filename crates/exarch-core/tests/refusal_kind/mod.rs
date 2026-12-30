//! Compares two refusals by variant, down to the malformation or violation.

use std::mem::Discriminant;
use std::mem::discriminant;

use exarch_core::ArchiveError;
use exarch_core::Malformation;
use exarch_core::Violation;

/// The variant of a refusal, down to the malformation or violation it names.
#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Malformed(Discriminant<Malformation>),
    Refused(Discriminant<Violation>),
    Other(Discriminant<ArchiveError>),
}

pub fn kind(error: &ArchiveError) -> Kind {
    match error {
        ArchiveError::InvalidArchive(malformation) => Kind::Malformed(discriminant(malformation)),
        ArchiveError::SecurityViolation { kind, .. } => Kind::Refused(discriminant(kind)),
        other => Kind::Other(discriminant(other)),
    }
}
