//! The plaintext side of OQALIS: the dotenv dialect v1 and the payload document
//! v1 that clients encrypt into snapshots.
//!
//! - [`dotenv`] parses files losslessly; [`edit`] changes them without touching
//!   bytes outside the edited span.
//! - [`Document`] pairs the exact source bytes with typed entries, serializes to
//!   RFC 8785 canonical JSON and validates decrypted plaintext fail-closed.
//!
//! Values may be secrets: no `Debug` impl here prints them.
//!
//! Status: implements the *proposed* dialect and payload schema v1, pending review.

pub mod classify;
mod document;
pub mod dotenv;
pub mod edit;
mod strict_json;
mod update;

pub use classify::{EntryType, suggest_type};
pub use document::{
    AppliedUpdate, Document, DocumentEntry, DocumentError, DocumentTooLarge, Imported,
    SCHEMA_VERSION,
};
pub use dotenv::{ParseError, ParseErrorCode};
pub use edit::{Edit, EditError};
pub use update::{UpdateEntry, UpdateError, parse_update};
