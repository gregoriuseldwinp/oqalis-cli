//! HTTPS client for oqalis-core. Tokens and passwords are only ever placed in
//! request headers or bodies, never in URLs, and never appear in errors.

use std::time::Duration;

use oqalis_protocol::VaultEnvelopeWire;
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::{Method, StatusCode, Url, redirect, tls};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// The beta API. Overridden by `--api-url` / `OQALIS_API_URL` and remembered after login.
pub const DEFAULT_API_URL: &str = "https://api.oqalis.my.id";

/// Every CLI token gets all scopes it needs for push, pull and vault recovery.
pub const CLI_SCOPES: &[&str] = &[
    "metadata:read",
    "metadata:write",
    "snapshots:read",
    "snapshots:write",
    "vault:read",
];

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// The server answered with an error body. `code` is a stable machine code.
    #[error("{code} (HTTP {status}{})", request_id.as_deref().map(|r| format!(", request id {r}")).unwrap_or_default())]
    Server {
        status: u16,
        code: String,
        request_id: Option<String>,
    },
    /// The server redirected; credentials are never sent to another location.
    #[error("the API answered with a redirect to {0}; run `oqalis login --api-url <new url>`")]
    Moved(String),
    #[error("could not reach the API: {0}")]
    Transport(String),
    #[error("unexpected response from the API")]
    Protocol,
}

impl ApiError {
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Server { code, .. } => Some(code),
            _ => None,
        }
    }

    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Server { status, .. } => Some(*status),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
    request_id: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: String,
}

/// Validates an API base URL: https only (plain http only for a loopback core
/// when `allow_insecure_loopback` is set), no credentials, query or fragment.
pub fn parse_api_url(raw: &str, allow_insecure_loopback: bool) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|_| "not a valid URL".to_owned())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the URL must not contain credentials".to_owned());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("the URL must not contain a query or fragment".to_owned());
    }
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => {}
        "http" if loopback && allow_insecure_loopback => {}
        "http" if loopback => {
            return Err(
                "plain http is only allowed for a local core with OQALIS_INSECURE_LOOPBACK=true"
                    .to_owned(),
            );
        }
        _ => return Err("the API URL must use https".to_owned()),
    }
    let mut url = url;
    let trimmed = url.path().trim_end_matches('/').to_owned();
    url.set_path(&trimmed);
    Ok(url)
}

pub struct Api {
    base: Url,
    http: Client,
}

// ----------------------------------------------------------------- responses

#[derive(Deserialize)]
pub struct SessionStep {
    pub session_token: Option<String>,
    pub challenge_token: Option<String>,
    pub next_step: Option<String>,
}

#[derive(Deserialize)]
pub struct DeviceStarted {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Deserialize)]
pub struct IssuedToken {
    pub token: String,
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub expires_at: String,
}

#[derive(Deserialize)]
pub struct Me {
    pub id: Uuid,
    pub email: String,
    pub credential: String,
    pub mfa_enabled: bool,
}

#[derive(Deserialize)]
pub struct Workspace {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub plan: String,
}

#[derive(Deserialize)]
struct Workspaces {
    workspaces: Vec<Workspace>,
}

#[derive(Deserialize)]
pub struct VaultEnvelopeJson {
    pub envelope: VaultEnvelopeWire,
}

#[derive(Deserialize)]
pub struct Project {
    pub id: Uuid,
    pub name: String,
}

#[derive(Deserialize)]
struct Projects {
    projects: Vec<Project>,
}

#[derive(Deserialize)]
pub struct Environment {
    pub id: Uuid,
    pub name: String,
}

#[derive(Deserialize)]
struct Environments {
    environments: Vec<Environment>,
}

/// A snapshot with its opaque envelope. The IDs are informational: clients build
/// the AAD from the context they requested.
#[derive(Deserialize)]
pub struct SnapshotJson {
    pub id: Uuid,
    pub revision: i64,
    pub envelope: oqalis_protocol::SnapshotEnvelopeWire,
}

#[derive(Deserialize)]
pub struct Head {
    pub revision: i64,
    pub snapshot: Option<SnapshotJson>,
}

#[derive(Deserialize)]
pub struct SnapshotMeta {
    pub id: Uuid,
    pub revision: i64,
    pub ciphertext_len: i64,
    pub actor_id: Uuid,
    pub created_at: String,
}

#[derive(Deserialize)]
struct SnapshotList {
    snapshots: Vec<SnapshotMeta>,
}

#[derive(Deserialize)]
pub struct Pushed {
    pub snapshot: SnapshotJson,
    pub replayed: bool,
}

pub enum DevicePoll {
    Issued(IssuedToken),
    Pending,
    SlowDown,
}

impl Api {
    pub fn new(base: Url) -> Result<Self, ApiError> {
        let http = Client::builder()
            .user_agent(concat!("oqalis-cli/", env!("CARGO_PKG_VERSION")))
            .https_only(base.scheme() == "https")
            .tls_version_min(tls::Version::TLS_1_3)
            // A redirect could carry the bearer token elsewhere; refuse instead.
            .redirect(redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        Ok(Self { base, http })
    }

    pub fn base(&self) -> &Url {
        &self.base
    }

    fn url(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        url.set_path(&format!("{}{path}", self.base.path().trim_end_matches('/')));
        url
    }

    fn request(&self, method: Method, path: &str, bearer: Option<&str>) -> RequestBuilder {
        let mut req = self.http.request(method, self.url(path));
        if let Some(t) = bearer {
            req = req.bearer_auth(t);
        }
        req
    }

    fn send(req: RequestBuilder) -> Result<Response, ApiError> {
        let res = req
            .send()
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        let status = res.status();
        if status.is_redirection() {
            let to = res
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("another location")
                .to_owned();
            return Err(ApiError::Moved(to));
        }
        if status.is_success() {
            return Ok(res);
        }
        Err(match res.json::<ErrorEnvelope>() {
            Ok(e) => ApiError::Server {
                status: status.as_u16(),
                code: e.error.code,
                request_id: e.request_id,
            },
            Err(_) => ApiError::Server {
                status: status.as_u16(),
                code: status
                    .canonical_reason()
                    .unwrap_or("error")
                    .to_ascii_lowercase()
                    .replace(' ', "_"),
                request_id: None,
            },
        })
    }

    fn json<T: DeserializeOwned>(req: RequestBuilder) -> Result<T, ApiError> {
        Self::send(req)?.json().map_err(|_| ApiError::Protocol)
    }

    // ------------------------------------------------------------- sign-in

    pub fn login(&self, email: &str, password: &str) -> Result<SessionStep, ApiError> {
        #[derive(Serialize)]
        struct Body<'a> {
            email: &'a str,
            password: &'a str,
        }
        Self::json(
            self.request(Method::POST, "/v1/auth/login", None)
                .json(&Body { email, password }),
        )
    }

    pub fn challenge_email(&self, challenge: &str, code: &str) -> Result<SessionStep, ApiError> {
        Self::json(
            self.request(Method::POST, "/v1/auth/challenge/email", Some(challenge))
                .json(&serde_json::json!({ "code": code })),
        )
    }

    pub fn resend_email_code(&self, challenge: &str) -> Result<(), ApiError> {
        Self::send(self.request(
            Method::POST,
            "/v1/auth/challenge/email/resend",
            Some(challenge),
        ))
        .map(drop)
    }

    pub fn challenge_totp(&self, challenge: &str, code: &str) -> Result<SessionStep, ApiError> {
        Self::json(
            self.request(Method::POST, "/v1/auth/challenge/totp", Some(challenge))
                .json(&serde_json::json!({ "code": code })),
        )
    }

    /// Revokes an interactive session.
    pub fn logout_session(&self, session: &str) -> Result<(), ApiError> {
        Self::send(self.request(Method::POST, "/v1/auth/logout", Some(session))).map(drop)
    }

    pub fn device_start(&self, client_name: &str) -> Result<DeviceStarted, ApiError> {
        Self::json(
            self.request(Method::POST, "/v1/auth/device", None)
                .json(&serde_json::json!({ "client_name": client_name })),
        )
    }

    pub fn device_poll(&self, device_code: &str) -> Result<DevicePoll, ApiError> {
        let req = self
            .request(Method::POST, "/v1/auth/device/token", None)
            .json(&serde_json::json!({ "device_code": device_code }));
        match Self::json::<IssuedToken>(req) {
            Ok(t) => Ok(DevicePoll::Issued(t)),
            Err(e) if e.code() == Some("authorization_pending") => Ok(DevicePoll::Pending),
            Err(e) if e.code() == Some("slow_down") => Ok(DevicePoll::SlowDown),
            Err(e) => Err(e),
        }
    }

    // ------------------------------------------------------------- account

    pub fn create_cli_token(
        &self,
        session: &str,
        name: &str,
        workspace_id: Uuid,
    ) -> Result<IssuedToken, ApiError> {
        let req = self
            .request(Method::POST, "/v1/cli-tokens", Some(session))
            .json(&serde_json::json!({
                "name": name,
                "workspace_id": workspace_id,
                "project_id": null,
                "scopes": CLI_SCOPES,
            }));
        Self::json(req)
    }

    pub fn revoke_cli_token(&self, token: &str, token_id: Uuid) -> Result<(), ApiError> {
        Self::send(self.request(
            Method::DELETE,
            &format!("/v1/cli-tokens/{token_id}"),
            Some(token),
        ))
        .map(drop)
    }

    pub fn me(&self, token: &str) -> Result<Me, ApiError> {
        Self::json(self.request(Method::GET, "/v1/me", Some(token)))
    }

    pub fn workspaces(&self, token: &str) -> Result<Vec<Workspace>, ApiError> {
        Self::json::<Workspaces>(self.request(Method::GET, "/v1/workspaces", Some(token)))
            .map(|w| w.workspaces)
    }

    // ------------------------------------------------------------- vault

    /// `None` when the workspace has no vault envelope yet.
    pub fn vault_envelope(
        &self,
        token: &str,
        workspace_id: Uuid,
    ) -> Result<Option<VaultEnvelopeWire>, ApiError> {
        let req = self.request(
            Method::GET,
            &format!("/v1/workspaces/{workspace_id}/vault-envelope"),
            Some(token),
        );
        match Self::json::<VaultEnvelopeJson>(req) {
            Ok(v) => Ok(Some(v.envelope)),
            Err(e) if e.status() == Some(StatusCode::NOT_FOUND.as_u16()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Creates the first vault envelope. Requires an interactive session.
    pub fn create_vault_envelope(
        &self,
        session: &str,
        workspace_id: Uuid,
        envelope: &VaultEnvelopeWire,
    ) -> Result<(), ApiError> {
        let req = self
            .request(
                Method::PUT,
                &format!("/v1/workspaces/{workspace_id}/vault-envelope"),
                Some(session),
            )
            .json(&serde_json::json!({ "expected_version": null, "envelope": envelope }));
        Self::send(req).map(drop)
    }
}

impl Api {
    // ------------------------------------------------------------- metadata

    pub fn projects(&self, token: &str, workspace_id: Uuid) -> Result<Vec<Project>, ApiError> {
        let path = format!("/v1/workspaces/{workspace_id}/projects");
        Self::json::<Projects>(self.request(Method::GET, &path, Some(token))).map(|p| p.projects)
    }

    pub fn create_project(
        &self,
        token: &str,
        workspace_id: Uuid,
        name: &str,
    ) -> Result<Project, ApiError> {
        let path = format!("/v1/workspaces/{workspace_id}/projects");
        Self::json(
            self.request(Method::POST, &path, Some(token))
                .json(&serde_json::json!({ "name": name })),
        )
    }

    pub fn environments(
        &self,
        token: &str,
        project_id: Uuid,
    ) -> Result<Vec<Environment>, ApiError> {
        let path = format!("/v1/projects/{project_id}/environments");
        Self::json::<Environments>(self.request(Method::GET, &path, Some(token)))
            .map(|e| e.environments)
    }

    pub fn create_environment(
        &self,
        token: &str,
        project_id: Uuid,
        name: &str,
    ) -> Result<Environment, ApiError> {
        let path = format!("/v1/projects/{project_id}/environments");
        Self::json(
            self.request(Method::POST, &path, Some(token))
                .json(&serde_json::json!({ "name": name })),
        )
    }

    // ------------------------------------------------------------- snapshots

    pub fn head(&self, token: &str, environment_id: Uuid) -> Result<Head, ApiError> {
        let path = format!("/v1/environments/{environment_id}/snapshots/head");
        Self::json(self.request(Method::GET, &path, Some(token)))
    }

    pub fn snapshot(
        &self,
        token: &str,
        environment_id: Uuid,
        id: Uuid,
    ) -> Result<SnapshotJson, ApiError> {
        let path = format!("/v1/environments/{environment_id}/snapshots/{id}");
        Self::json(self.request(Method::GET, &path, Some(token)))
    }

    pub fn history(
        &self,
        token: &str,
        environment_id: Uuid,
        limit: u32,
    ) -> Result<Vec<SnapshotMeta>, ApiError> {
        let mut url = self.url(&format!("/v1/environments/{environment_id}/snapshots"));
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string());
        let req = self.http.get(url).bearer_auth(token);
        Self::json::<SnapshotList>(req).map(|l| l.snapshots)
    }

    /// Compare-and-swap push. Retried on network failure with the *same* bytes
    /// and idempotency key, so a retry can never create a second snapshot.
    pub fn push(
        &self,
        token: &str,
        environment_id: Uuid,
        expected_revision: i64,
        envelope: &oqalis_protocol::SnapshotEnvelopeWire,
        idempotency_key: &str,
    ) -> Result<Pushed, ApiError> {
        let path = format!("/v1/environments/{environment_id}/snapshots");
        let body = serde_json::to_vec(&serde_json::json!({
            "expected_revision": expected_revision,
            "envelope": envelope,
        }))
        .map_err(|_| ApiError::Protocol)?;
        let mut delay = Duration::from_secs(1);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let req = self
                .request(Method::POST, &path, Some(token))
                .header("content-type", "application/json")
                .header("idempotency-key", idempotency_key)
                .body(body.clone());
            match Self::json(req) {
                Err(ApiError::Transport(_)) if attempt < 3 => {
                    std::thread::sleep(delay);
                    delay *= 2;
                }
                other => return other,
            }
        }
    }
}

/// An interactive session, revoked on the server when dropped so it never
/// outlives the command that needed it.
pub struct Session<'a> {
    api: &'a Api,
    token: Zeroizing<String>,
}

impl<'a> Session<'a> {
    pub fn new(api: &'a Api, token: String) -> Self {
        Self {
            api,
            token: Zeroizing::new(token),
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.api.logout_session(&self.token) {
            eprintln!("warning: could not end the temporary session ({e}); it expires on its own");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_url_rules() {
        assert_eq!(
            parse_api_url("https://api.oqalis.my.id/", false)
                .unwrap()
                .as_str(),
            "https://api.oqalis.my.id/"
        );
        assert!(parse_api_url("http://api.oqalis.my.id", true).is_err());
        assert!(parse_api_url("http://127.0.0.1:8080", false).is_err());
        assert!(parse_api_url("http://127.0.0.1:8080", true).is_ok());
        assert!(parse_api_url("https://user:pw@api.oqalis.my.id", false).is_err());
        assert!(parse_api_url("https://api.oqalis.my.id/?x=1", false).is_err());
        assert!(parse_api_url("ftp://api.oqalis.my.id", false).is_err());
    }

    #[test]
    fn paths_join_under_a_base_prefix() {
        let api = Api::new(parse_api_url("https://example.test/core/", false).unwrap()).unwrap();
        assert_eq!(
            api.url("/v1/me").as_str(),
            "https://example.test/core/v1/me"
        );
        let api = Api::new(parse_api_url("https://example.test", false).unwrap()).unwrap();
        assert_eq!(api.url("/v1/me").as_str(), "https://example.test/v1/me");
    }
}
