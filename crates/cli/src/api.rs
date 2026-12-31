//! HTTPS client for oqalis-core. Tokens and passwords are only ever placed in
//! request headers or bodies, never in URLs, and never appear in errors.

use std::time::Duration;

use oqalis_protocol::{
    DepositKeyWire, EnvironmentKeyGrantWire, PendingUpdateWire, UserKeyWire, VaultEnvelopeWire,
};
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::{Method, StatusCode, Url, redirect, tls};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// The beta API. Overridden by `--api-url` / `OQALIS_API_URL` and remembered after login.
pub const DEFAULT_API_URL: &str = "https://api.oqalis.com";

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

/// Largest response body read. The biggest legitimate one is a snapshot
/// (256 KiB of plaintext, base64url) with its metadata.
const MAX_RESPONSE_LEN: u64 = 2 * 1024 * 1024;

/// Server text that is only ever shown: control characters are replaced, so a
/// response cannot send escape sequences to the terminal.
fn shown<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    String::deserialize(d).map(|s| crate::prompt::printable(&s))
}

fn shown_opt<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d).map(|s| s.map(|s| crate::prompt::printable(&s)))
}

fn shown_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Vec::<String>::deserialize(d).map(|v| v.iter().map(|s| crate::prompt::printable(s)).collect())
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
    #[serde(default, deserialize_with = "shown_opt")]
    request_id: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(deserialize_with = "shown")]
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
    pub session_token: Option<Zeroizing<String>>,
    pub challenge_token: Option<Zeroizing<String>>,
    pub next_step: Option<String>,
}

#[derive(Deserialize)]
pub struct DeviceStarted {
    pub device_code: Zeroizing<String>,
    #[serde(deserialize_with = "shown")]
    pub user_code: String,
    #[serde(deserialize_with = "shown")]
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Deserialize)]
pub struct IssuedToken {
    pub token: Zeroizing<String>,
    pub id: Uuid,
    pub workspace_id: Uuid,
    #[serde(deserialize_with = "shown")]
    pub expires_at: String,
}

#[derive(Deserialize)]
pub struct Me {
    pub id: Uuid,
    #[serde(deserialize_with = "shown")]
    pub email: String,
    #[serde(deserialize_with = "shown")]
    pub credential: String,
    pub mfa_enabled: bool,
}

#[derive(Deserialize)]
pub struct Workspace {
    pub id: Uuid,
    #[serde(deserialize_with = "shown")]
    pub kind: String,
    #[serde(deserialize_with = "shown")]
    pub name: String,
    #[serde(deserialize_with = "shown")]
    pub plan: String,
    /// The caller's role: owner, admin, member or viewer.
    #[serde(deserialize_with = "shown")]
    pub role: String,
    #[serde(deserialize_with = "shown_list")]
    pub modules: Vec<String>,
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
pub struct UserKeyJson {
    pub key: UserKeyWire,
    /// The owner's signing-key signature over this key, once bound.
    #[serde(default)]
    pub binding_signature: Option<String>,
    #[serde(default)]
    pub binding_signing_key_version: Option<i32>,
}

#[derive(Deserialize)]
struct UserKeys {
    keys: Vec<UserKeyJson>,
}

/// One version of the caller's signing key: the Ed25519 public key and its
/// seed wrapped under the vault key.
#[derive(Deserialize)]
pub struct SigningKeyJson {
    pub version: i32,
    pub public_key: String,
    pub wrapped_private_key: String,
}

#[derive(Deserialize)]
struct SigningKeys {
    keys: Vec<SigningKeyJson>,
}

/// One roster statement as the server stores it, with its signature.
#[derive(Deserialize)]
pub struct RosterEntry {
    /// The exact canonical string that was signed.
    #[serde(default)]
    pub statement_json: Option<String>,
    /// The parsed form, from a core that does not send the string.
    #[serde(default)]
    pub statement: Option<oqalis_protocol::Statement>,
    /// The signer's key as the server recorded it when the statement was
    /// written, for a signer who has left since. Not trusted by itself.
    #[serde(default)]
    pub signer_public_key: Option<String>,
    pub signature: String,
}

/// A member who can set values for an environment but has no endorsement of
/// its deposit key yet, which the caller can give.
#[derive(Deserialize)]
pub struct EndorsementRequest {
    pub environment_id: Uuid,
    pub deposit_key_version: i32,
    pub user_id: Uuid,
    pub user_key_version: i32,
}

#[derive(Deserialize)]
struct KindOnly {
    #[serde(default)]
    kind: String,
}

#[derive(Deserialize)]
struct RosterPage {
    statements: Vec<RosterEntry>,
    next_after: Option<i64>,
}

/// One version of a member's public key, as the server claims it. Clients pin
/// these on first use and never trust a changed one silently.
#[derive(Deserialize)]
pub struct MemberKey {
    pub user_id: Uuid,
    pub version: i32,
    pub public_key: String,
    /// For an X25519 key: its owner's signing-key signature over it, if bound.
    #[serde(default)]
    pub binding_signature: Option<String>,
    #[serde(default)]
    pub binding_signing_key_version: Option<i32>,
}

/// The X25519 keys and the signing keys of a workspace's members.
#[derive(Deserialize)]
pub struct MemberKeys {
    pub keys: Vec<MemberKey>,
    /// Absent from a core that predates signing keys.
    #[serde(default)]
    pub signing_keys: Vec<MemberKey>,
}

#[derive(Clone, Deserialize)]
pub struct Member {
    pub user_id: Uuid,
    #[serde(deserialize_with = "shown")]
    pub email: String,
    #[serde(deserialize_with = "shown")]
    pub role: String,
    /// Environments a member or viewer may use; owners and admins reach all.
    pub environment_ids: Vec<Uuid>,
}

#[derive(Deserialize)]
struct Members {
    members: Vec<Member>,
}

/// A grant of one environment-key version to the caller.
#[derive(Deserialize)]
pub struct GrantJson {
    pub key_version: i32,
    pub user_key_version: i32,
    pub granter_id: Uuid,
    pub granter_key_version: i32,
    pub enc: String,
    pub sealed_key: String,
}

#[derive(Deserialize)]
pub struct EnvironmentKeys {
    /// 0 until the first version exists.
    pub key_version: i32,
    /// Someone lost access: a new version is needed before the next push.
    pub rotation_due: bool,
    /// Whether the head is sealed under the current key version; absent from
    /// a core that rotates in two steps.
    #[serde(default)]
    pub head_resealed: Option<bool>,
    pub grants: Vec<GrantJson>,
}

/// What a new key version brought with it: the re-sealed head, if one was sent.
#[derive(Default, Deserialize)]
pub struct KeyCreated {
    #[serde(default)]
    pub snapshot_id: Option<Uuid>,
    #[serde(default)]
    pub revision: Option<i64>,
}

/// Someone reaches an environment but lacks its current key, which the caller holds.
#[derive(Deserialize)]
pub struct KeyRequest {
    pub environment_id: Uuid,
    pub key_version: i32,
    pub user_id: Uuid,
    pub user_key_version: i32,
}

#[derive(Deserialize)]
struct KeyRequests {
    requests: Vec<KeyRequest>,
}

#[derive(Deserialize)]
pub struct DepositKeyJson {
    pub key: DepositKeyWire,
}

#[derive(Deserialize)]
pub struct PendingUpdateJson {
    pub id: Uuid,
    /// Who submitted it, as the server recorded it. The client binds the
    /// sender through the update's authentication, not through this field.
    pub created_by: Uuid,
    #[serde(deserialize_with = "shown")]
    pub created_at: String,
    pub update: PendingUpdateWire,
}

#[derive(Deserialize)]
struct PendingUpdates {
    updates: Vec<PendingUpdateJson>,
}

/// A vault link as both devices see it; fields appear as the steps complete.
#[derive(Deserialize)]
pub struct VaultLink {
    pub id: Uuid,
    #[serde(deserialize_with = "shown")]
    pub client_name: String,
    #[serde(deserialize_with = "shown")]
    pub state: String,
    #[serde(deserialize_with = "shown")]
    pub created_at: String,
    pub commitment: String,
    pub approver_nonce: Option<String>,
    /// The approving device's one-time key; absent from an older approver.
    #[serde(default)]
    pub approver_public_key: Option<String>,
    pub public_key: Option<String>,
    pub vault_version: Option<i32>,
    pub enc: Option<String>,
    pub sealed_key: Option<String>,
}

#[derive(Deserialize)]
struct VaultLinks {
    links: Vec<VaultLink>,
}

#[derive(Deserialize)]
pub struct Project {
    pub id: Uuid,
    #[serde(deserialize_with = "shown")]
    pub name: String,
}

#[derive(Deserialize)]
struct Projects {
    projects: Vec<Project>,
}

#[derive(Deserialize)]
pub struct Environment {
    pub id: Uuid,
    #[serde(deserialize_with = "shown")]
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
    #[serde(deserialize_with = "shown")]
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
    /// `for_assistant`: the requests come from the MCP server, on behalf of an
    /// AI assistant. They say so, so that the server's records can tell them
    /// apart from what the person did. A label for the record, not a limit:
    /// what the assistant may do is decided in this client.
    pub fn new(base: Url, for_assistant: bool) -> Result<Self, ApiError> {
        let mut headers = reqwest::header::HeaderMap::new();
        if for_assistant {
            headers.insert(
                "x-oqalis-client",
                reqwest::header::HeaderValue::from_static("mcp"),
            );
        }
        let http = Client::builder()
            .user_agent(if for_assistant {
                concat!("oqalis-cli/", env!("CARGO_PKG_VERSION"), " (mcp)")
            } else {
                concat!("oqalis-cli/", env!("CARGO_PKG_VERSION"))
            })
            .default_headers(headers)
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
                .unwrap_or("another location");
            return Err(ApiError::Moved(crate::prompt::printable(to)));
        }
        if status.is_success() {
            return Ok(res);
        }
        Err(match Self::read::<ErrorEnvelope>(res) {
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

    /// Reads a JSON body of at most [`MAX_RESPONSE_LEN`] bytes.
    fn read<T: DeserializeOwned>(res: Response) -> Result<T, ApiError> {
        use std::io::Read;
        // Responses carry tokens and wrapped keys, so the raw body is wiped too.
        let mut body = Zeroizing::new(Vec::new());
        res.take(MAX_RESPONSE_LEN + 1)
            .read_to_end(&mut body)
            .map_err(|_| ApiError::Protocol)?;
        if body.len() as u64 > MAX_RESPONSE_LEN {
            return Err(ApiError::Protocol);
        }
        serde_json::from_slice(&body).map_err(|_| ApiError::Protocol)
    }

    fn json<T: DeserializeOwned>(req: RequestBuilder) -> Result<T, ApiError> {
        Self::read(Self::send(req)?)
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

    /// `None` when the account has no vault envelope yet.
    pub fn vault_envelope(&self, token: &str) -> Result<Option<VaultEnvelopeWire>, ApiError> {
        let req = self.request(Method::GET, "/v1/me/vault-envelope", Some(token));
        Self::optional::<VaultEnvelopeJson>(req).map(|v| v.map(|v| v.envelope))
    }

    /// Creates the first vault envelope. Requires an interactive session.
    pub fn create_vault_envelope(
        &self,
        session: &str,
        envelope: &VaultEnvelopeWire,
    ) -> Result<(), ApiError> {
        let req = self
            .request(Method::PUT, "/v1/me/vault-envelope", Some(session))
            .json(&serde_json::json!({ "expected_version": null, "envelope": envelope }));
        Self::send(req).map(drop)
    }

    fn optional<T: DeserializeOwned>(req: RequestBuilder) -> Result<Option<T>, ApiError> {
        match Self::json(req) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.status() == Some(StatusCode::NOT_FOUND.as_u16()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    // ------------------------------------------------------------- vault links

    pub fn create_vault_link(
        &self,
        token: &str,
        id: Uuid,
        client_name: &str,
        commitment: &str,
    ) -> Result<VaultLink, ApiError> {
        Self::json(
            self.request(Method::POST, "/v1/me/vault-links", Some(token))
                .json(&serde_json::json!({
                    "id": id,
                    "client_name": client_name,
                    "commitment": commitment,
                })),
        )
    }

    pub fn vault_links(&self, token: &str) -> Result<Vec<VaultLink>, ApiError> {
        Self::json::<VaultLinks>(self.request(Method::GET, "/v1/me/vault-links", Some(token)))
            .map(|l| l.links)
    }

    pub fn vault_link(&self, token: &str, id: Uuid) -> Result<VaultLink, ApiError> {
        Self::json(self.request(Method::GET, &format!("/v1/vault-links/{id}"), Some(token)))
    }

    /// One step of a link: `nonce`, `reveal` or `seal`.
    pub fn vault_link_step(
        &self,
        token: &str,
        id: Uuid,
        step: &str,
        body: &serde_json::Value,
    ) -> Result<VaultLink, ApiError> {
        let path = format!("/v1/vault-links/{id}/{step}");
        Self::json(self.request(Method::POST, &path, Some(token)).json(body))
    }

    pub fn delete_vault_link(&self, token: &str, id: Uuid) -> Result<(), ApiError> {
        Self::send(self.request(
            Method::DELETE,
            &format!("/v1/vault-links/{id}"),
            Some(token),
        ))
        .map(drop)
    }

    // ------------------------------------------------------------- keys

    /// The caller's key versions, private keys still wrapped under the vault key.
    pub fn user_keys(&self, token: &str) -> Result<Vec<UserKeyWire>, ApiError> {
        self.user_keys_with_bindings(token)
            .map(|keys| keys.into_iter().map(|k| k.key).collect())
    }

    /// The caller's key pairs with what binds each to their identity.
    pub fn user_keys_with_bindings(&self, token: &str) -> Result<Vec<UserKeyJson>, ApiError> {
        Self::json::<UserKeys>(self.request(Method::GET, "/v1/me/keys", Some(token)))
            .map(|k| k.keys)
    }

    /// Creates or rotates the caller's key pair, bound to their identity when
    /// `binding` (signing key version, signature) is given. Requires an
    /// interactive session.
    pub fn put_user_key(
        &self,
        session: &str,
        expected_version: Option<i32>,
        key: &UserKeyWire,
        binding: Option<(i32, &str)>,
    ) -> Result<(), ApiError> {
        let mut body = serde_json::json!({ "expected_version": expected_version, "key": key });
        if let Some((signing_key_version, signature)) = binding {
            body["signing_key_version"] = signing_key_version.into();
            body["binding_signature"] = signature.into();
        }
        let req = self
            .request(Method::PUT, "/v1/me/keys", Some(session))
            .json(&body);
        Self::send(req).map(drop)
    }

    /// Binds an existing key pair of the caller to their identity, once.
    pub fn put_key_binding(
        &self,
        session: &str,
        version: i32,
        signing_key_version: i32,
        signature: &str,
    ) -> Result<(), ApiError> {
        let path = format!("/v1/me/keys/{version}/binding");
        let req = self
            .request(Method::PUT, &path, Some(session))
            .json(&serde_json::json!({
                "signing_key_version": signing_key_version,
                "binding_signature": signature,
            }));
        Self::send(req).map(drop)
    }

    pub fn member_keys(&self, token: &str, workspace_id: Uuid) -> Result<MemberKeys, ApiError> {
        let path = format!("/v1/workspaces/{workspace_id}/member-keys");
        Self::json(self.request(Method::GET, &path, Some(token)))
    }

    /// Every roster statement of the workspace, oldest first. Empty when the
    /// membership was never signed, or the core predates the roster.
    pub fn roster(&self, token: &str, workspace_id: Uuid) -> Result<Vec<RosterEntry>, ApiError> {
        /// Far beyond any real roster; stops a server that never ends the list.
        const MAX_PAGES: usize = 500;
        let mut all = Vec::new();
        let mut after = 0i64;
        for _ in 0..MAX_PAGES {
            let mut url = self.url(&format!("/v1/workspaces/{workspace_id}/roster"));
            url.query_pairs_mut()
                .append_pair("after", &after.to_string());
            let page = match Self::json::<RosterPage>(self.http.get(url).bearer_auth(token)) {
                Ok(p) => p,
                Err(e) if e.status() == Some(404) && all.is_empty() => return Ok(all),
                Err(e) => return Err(e),
            };
            all.extend(page.statements);
            match page.next_after {
                Some(next) if next > after => after = next,
                Some(_) => return Err(ApiError::Protocol),
                None => return Ok(all),
            }
        }
        Err(ApiError::Protocol)
    }

    /// Appends a statement signed by the caller.
    pub fn append_roster(
        &self,
        token: &str,
        workspace_id: Uuid,
        statement: &oqalis_protocol::Statement,
        signature: &str,
    ) -> Result<(), ApiError> {
        let path = format!("/v1/workspaces/{workspace_id}/roster");
        let req = self
            .request(Method::POST, &path, Some(token))
            .json(&serde_json::json!({ "statement": statement, "signature": signature }));
        Self::send(req).map(drop)
    }

    /// The caller's signing keys, newest first. A core without them answers
    /// "not found", which is the same as having none.
    pub fn signing_keys(&self, token: &str) -> Result<Vec<SigningKeyJson>, ApiError> {
        match Self::json::<SigningKeys>(self.request(
            Method::GET,
            "/v1/me/signing-keys",
            Some(token),
        )) {
            Ok(k) => Ok(k.keys),
            Err(e) if e.status() == Some(404) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// Adds the caller's next signing key. Requires an interactive session.
    pub fn put_signing_key(
        &self,
        session: &str,
        version: i32,
        public_key: &str,
        wrapped_private_key: &str,
    ) -> Result<(), ApiError> {
        let req = self
            .request(Method::PUT, "/v1/me/signing-keys", Some(session))
            .json(&serde_json::json!({
                "version": version,
                "public_key": public_key,
                "wrapped_private_key": wrapped_private_key,
            }));
        Self::send(req).map(drop)
    }

    pub fn members(&self, token: &str, workspace_id: Uuid) -> Result<Vec<Member>, ApiError> {
        let path = format!("/v1/workspaces/{workspace_id}/members");
        Self::json::<Members>(self.request(Method::GET, &path, Some(token))).map(|m| m.members)
    }

    pub fn environment_keys(
        &self,
        token: &str,
        environment_id: Uuid,
    ) -> Result<EnvironmentKeys, ApiError> {
        let path = format!("/v1/environments/{environment_id}/keys");
        Self::json(self.request(Method::GET, &path, Some(token)))
    }

    /// Creates key version `version` (current + 1) with a grant for everyone
    /// who reaches the environment.
    pub fn create_environment_key(
        &self,
        token: &str,
        environment_id: Uuid,
        version: i32,
        grants: &[EnvironmentKeyGrantWire],
        snapshot: Option<(i64, &oqalis_protocol::SnapshotEnvelopeWire)>,
        deposit_key: Option<(&DepositKeyWire, &[oqalis_protocol::DepositEndorsementWire])>,
    ) -> Result<KeyCreated, ApiError> {
        let path = format!("/v1/environments/{environment_id}/keys");
        let mut body = serde_json::json!({ "version": version, "grants": grants });
        if let Some((expected_revision, envelope)) = snapshot {
            body["snapshot"] =
                serde_json::json!({ "expected_revision": expected_revision, "envelope": envelope });
        }
        if let Some((key, endorsements)) = deposit_key {
            body["deposit_key"] = serde_json::json!({ "key": key, "endorsements": endorsements });
        }
        let res = Self::send(self.request(Method::POST, &path, Some(token)).json(&body))?;
        // A core that rotates in two steps answers without a body.
        Ok(Self::read(res).unwrap_or_default())
    }

    /// Gives an existing key version to members who reach the environment.
    pub fn deliver_grants(
        &self,
        token: &str,
        environment_id: Uuid,
        version: i32,
        grants: &[EnvironmentKeyGrantWire],
    ) -> Result<(), ApiError> {
        let path = format!("/v1/environments/{environment_id}/keys/{version}/grants");
        let req = self
            .request(Method::POST, &path, Some(token))
            .json(&serde_json::json!({ "grants": grants }));
        Self::send(req).map(drop)
    }

    pub fn key_requests(
        &self,
        token: &str,
        workspace_id: Uuid,
    ) -> Result<Vec<KeyRequest>, ApiError> {
        let path = format!("/v1/workspaces/{workspace_id}/key-requests");
        Self::json::<KeyRequests>(self.request(Method::GET, &path, Some(token))).map(|r| r.requests)
    }

    /// Records that an AI assistant asked for something through the MCP
    /// server, before it is done. The server keeps it with the account, the
    /// token and the address the request came from.
    pub fn assistant_event(
        &self,
        token: &str,
        environment_id: Uuid,
        tool: &str,
        detail: Option<&str>,
    ) -> Result<(), ApiError> {
        let path = format!("/v1/environments/{environment_id}/assistant-events");
        let req = self
            .request(Method::POST, &path, Some(token))
            .json(&serde_json::json!({ "tool": tool, "detail": detail }));
        Self::send(req).map(drop)
    }

    /// Members waiting for a deposit-key endorsement the caller can give.
    /// Empty from a core without endorsements.
    pub fn endorsement_requests(
        &self,
        token: &str,
        workspace_id: Uuid,
    ) -> Result<Vec<EndorsementRequest>, ApiError> {
        #[derive(Deserialize)]
        struct List {
            requests: Vec<serde_json::Value>,
        }
        let mut url = self.url(&format!("/v1/workspaces/{workspace_id}/key-requests"));
        url.query_pairs_mut()
            .append_pair("kinds", "deposit_endorsement");
        let list = match Self::json::<List>(self.http.get(url).bearer_auth(token)) {
            Ok(l) => l,
            Err(e) if matches!(e.status(), Some(400 | 404)) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        // A core that ignores `kinds` answers with grant requests only.
        list.requests
            .into_iter()
            .filter(|v| {
                serde_json::from_value::<KindOnly>(v.clone())
                    .is_ok_and(|k| k.kind == "deposit_endorsement")
            })
            .map(|v| serde_json::from_value(v).map_err(|_| ApiError::Protocol))
            .collect()
    }

    /// Gives a deposit-key version's endorsement to members who lack one.
    pub fn deliver_endorsements(
        &self,
        token: &str,
        environment_id: Uuid,
        version: i32,
        endorsements: &[oqalis_protocol::DepositEndorsementWire],
    ) -> Result<(), ApiError> {
        let path = format!("/v1/environments/{environment_id}/deposit-key/{version}/endorsements");
        let req = self
            .request(Method::POST, &path, Some(token))
            .json(&serde_json::json!({ "endorsements": endorsements }));
        Self::send(req).map(drop)
    }

    // ------------------------------------------------------------- write-only updates

    /// The environment's deposit key: the current one, or an older `version` to
    /// open updates sealed to it. `None` when there is no such key.
    pub fn deposit_key(
        &self,
        token: &str,
        environment_id: Uuid,
        version: Option<i32>,
    ) -> Result<Option<DepositKeyWire>, ApiError> {
        let mut url = self.url(&format!("/v1/environments/{environment_id}/deposit-key"));
        if let Some(v) = version {
            url.query_pairs_mut().append_pair("version", &v.to_string());
        }
        Self::optional::<DepositKeyJson>(self.http.get(url).bearer_auth(token))
            .map(|k| k.map(|k| k.key))
    }

    /// Creates or rotates the deposit key. Requires an interactive session.
    pub fn put_deposit_key(
        &self,
        session: &str,
        environment_id: Uuid,
        expected_version: Option<i32>,
        key: &DepositKeyWire,
        endorsements: Option<&[oqalis_protocol::DepositEndorsementWire]>,
    ) -> Result<(), ApiError> {
        let path = format!("/v1/environments/{environment_id}/deposit-key");
        let mut body = serde_json::json!({ "expected_version": expected_version, "key": key });
        if let Some(endorsements) = endorsements {
            body["endorsements"] = serde_json::json!(endorsements);
        }
        let req = self.request(Method::PUT, &path, Some(session)).json(&body);
        Self::send(req).map(drop)
    }

    /// Updates waiting to be merged, oldest first.
    pub fn pending_updates(
        &self,
        token: &str,
        environment_id: Uuid,
    ) -> Result<Vec<PendingUpdateJson>, ApiError> {
        let path = format!("/v1/environments/{environment_id}/pending-updates");
        Self::json::<PendingUpdates>(self.request(Method::GET, &path, Some(token)))
            .map(|u| u.updates)
    }

    /// Records that these updates were merged into `snapshot_id`.
    pub fn mark_updates_applied(
        &self,
        token: &str,
        environment_id: Uuid,
        snapshot_id: Uuid,
        update_ids: &[Uuid],
    ) -> Result<(), ApiError> {
        let path = format!("/v1/environments/{environment_id}/pending-updates/applied");
        let req = self
            .request(Method::POST, &path, Some(token))
            .json(&serde_json::json!({ "snapshot_id": snapshot_id, "update_ids": update_ids }));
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

    /// Metadata of the snapshot with exactly this revision; `None` when it does
    /// not exist (never pushed, or pruned).
    pub fn snapshot_at_revision(
        &self,
        token: &str,
        environment_id: Uuid,
        revision: i64,
    ) -> Result<Option<SnapshotMeta>, ApiError> {
        let mut url = self.url(&format!("/v1/environments/{environment_id}/snapshots"));
        url.query_pairs_mut()
            .append_pair("limit", "1")
            .append_pair("before_revision", &revision.saturating_add(1).to_string());
        let req = self.http.get(url).bearer_auth(token);
        Ok(Self::json::<SnapshotList>(req)?
            .snapshots
            .into_iter()
            .find(|s| s.revision == revision))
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
    pub fn new(api: &'a Api, token: Zeroizing<String>) -> Self {
        Self { api, token }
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
            parse_api_url("https://api.oqalis.com/", false)
                .unwrap()
                .as_str(),
            "https://api.oqalis.com/"
        );
        assert!(parse_api_url("http://api.oqalis.com", true).is_err());
        assert!(parse_api_url("http://127.0.0.1:8080", false).is_err());
        assert!(parse_api_url("http://127.0.0.1:8080", true).is_ok());
        assert!(parse_api_url("https://user:pw@api.oqalis.com", false).is_err());
        assert!(parse_api_url("https://api.oqalis.com/?x=1", false).is_err());
        assert!(parse_api_url("ftp://api.oqalis.com", false).is_err());
    }

    #[test]
    fn server_text_is_made_printable() {
        let m: Member = serde_json::from_str(
            r#"{"user_id":"00000000-0000-4000-8000-000000000001","email":"a@b.c\u001b[2Kx","role":"owner","environment_ids":[]}"#,
        )
        .unwrap();
        assert_eq!(m.email, "a@b.c?[2Kx");
        let e: ErrorEnvelope =
            serde_json::from_str(r#"{"error":{"code":"bad\rcode"},"request_id":null}"#).unwrap();
        assert_eq!(e.error.code, "bad?code");
    }

    #[test]
    fn paths_join_under_a_base_prefix() {
        let api = Api::new(
            parse_api_url("https://example.test/core/", false).unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(
            api.url("/v1/me").as_str(),
            "https://example.test/core/v1/me"
        );
        let api = Api::new(parse_api_url("https://example.test", false).unwrap(), false).unwrap();
        assert_eq!(api.url("/v1/me").as_str(), "https://example.test/v1/me");
    }
}
