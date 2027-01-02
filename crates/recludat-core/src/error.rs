//! The two ways in which Vault says no.
use thiserror::Error;

/// A failure without any detail. The caller learns only that there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("provider-refused")]
pub struct Denied;

/// Why a change is not made. A client sees the reason, so it never depends on
/// a value that this client cannot read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Refusal {
    #[error("ambiguous-field")]
    AmbiguousField,
    #[error("field-not-found")]
    FieldNotFound,
    #[error("field-type-changed")]
    FieldTypeChanged,
    #[error("folder-not-empty")]
    FolderNotEmpty,
    #[error("name-in-use")]
    NameInUse,
    #[error("not-empty")]
    NotEmpty,
    #[error("too-long")]
    TooLong,
    #[error("unreadable-version")]
    UnreadableVersion,
    #[error("unsupported-field")]
    UnsupportedField,
    #[error("unsupported-item")]
    UnsupportedItem,
    #[error("unsupported-value")]
    UnsupportedValue,
    #[error("uri-not-found")]
    UriNotFound,
}

/// Why a change stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Stop {
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error(transparent)]
    Failed(#[from] Denied),
}
