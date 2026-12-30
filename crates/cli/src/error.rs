use crate::api::ApiError;
use crate::store::StoreError;

/// Everything a command can fail with. Messages never contain tokens, keys,
/// passwords or file values.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("not signed in; run `oqalis login`")]
    NotSignedIn,
    #[error("{}", describe(.0))]
    Api(#[from] ApiError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("input: {0}")]
    Input(#[from] std::io::Error),
    #[error("{0}")]
    Message(String),
}

impl CliError {
    pub fn msg(s: impl Into<String>) -> Self {
        Self::Message(s.into())
    }
}

/// Friendly text for the API error codes a user can act on.
fn describe(e: &ApiError) -> String {
    let hint = match e.code() {
        Some("invalid_credentials") => "email or password is incorrect",
        Some("invalid_code") => "that code is not valid",
        Some("expired_token") => "the code or token has expired",
        Some("unauthenticated") => {
            "your sign-in has ended or was revoked; run `oqalis login` (or replace OQALIS_TOKEN)"
        }
        Some("rate_limited") => "too many attempts; wait a minute and try again",
        Some("unavailable") => "OQALIS is unavailable right now; try again shortly",
        Some("access_denied") => "the request was denied",
        Some("forbidden") => {
            "not allowed: this token's scopes or your role in the workspace do not cover that"
        }
        Some("payment_required") => {
            "this workspace is restricted until its open invoice is paid: reading works, changes do not"
        }
        Some("vault_not_initialized") => {
            "your account has no vault or key pair yet; run `oqalis vault init`"
        }
        Some("module_not_in_plan") => "this workspace's plan does not include that",
        Some("not_found") => "not found",
        _ => return e.to_string(),
    };
    match e {
        ApiError::Server {
            request_id: Some(id),
            ..
        } => format!("{hint} (request id {id})"),
        _ => hint.to_owned(),
    }
}
