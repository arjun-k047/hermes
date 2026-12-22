//! Firebase backend: the parts that need no network.
//!
//! Hermes can carry chat through a Firebase project instead of, or alongside,
//! Gmail. The design is described in `docs/firebase.md`; in short:
//!
//! - Users sign in with Firebase Authentication (email and password) over its
//!   REST API. The ID token is sent with each database request; the refresh
//!   token is kept in the system keyring.
//! - Messages go through the Realtime Database, which streams changes over
//!   HTTPS as server-sent events, so a client needs no Firebase SDK. Each
//!   message is written once into every recipient's inbox
//!   (`/inbox/<uid>/<id>`), in one multi-path update. Only the owner of an
//!   inbox can read it, and deletes each message once it is in the history on
//!   their computer ([`crate::history`]).
//! - The security rules (`firebase/database.rules.json`) accept a message
//!   into an inbox only from someone its owner has accepted, except
//!   invitations, which become chat requests as with Gmail. An invitation is
//!   stored under its sender's user ID, so each sender has one place for it.
//!
//! This module holds what needs no network: address keys, push IDs, request
//! URLs and bodies, replies and errors of Firebase Authentication, the
//! message format and the event-stream parser. [`crate::cloud`] sends the
//! requests.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::base_address;
use crate::message::{ChatMessage, Kind, Protection};

/// Web API key built into this binary, if it was built with one
/// (`HERMES_FIREBASE_API_KEY` at build time); the settings file overrides it.
pub const BUILT_IN_API_KEY: Option<&str> = option_env!("HERMES_FIREBASE_API_KEY");
/// Realtime Database URL built into this binary, like [`BUILT_IN_API_KEY`].
pub const BUILT_IN_DATABASE_URL: Option<&str> = option_env!("HERMES_FIREBASE_DATABASE_URL");

/// Firebase Authentication REST endpoints, under Google's Identity Toolkit API.
const AUTH_BASE: &str = "https://identitytoolkit.googleapis.com/v1/accounts";
/// Endpoint that exchanges a refresh token for a new ID token.
const TOKEN_URL: &str = "https://securetoken.googleapis.com/v1/token";
/// Characters of a Firebase push ID, in sort order.
const PUSH_CHARS: &[u8; 64] = b"-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz";

/// Longest message body the security rules accept.
pub const MAX_BODY_LEN: usize = 4000;
/// Longest sealed message the security rules accept as a body. A text of
/// [`MAX_BODY_LEN`] with the longest name and group stays below it.
#[cfg(test)]
pub const MAX_SEALED_LEN: usize = 18_000;
/// Longest sender name the security rules accept, in UTF-16 units.
pub const MAX_FROM_NAME_LEN: usize = 40;
/// Most recipients the security rules accept in one message.
pub const MAX_RECIPIENTS: usize = 50;
/// Latest time a message can carry: the end of the year 9999, in milliseconds.
const MAX_SENT_AT: i64 = 253_402_300_799_999;

/// The two values a client needs to reach the Hermes Firebase project.
///
/// Neither is secret: the Web API key identifies the project to Firebase
/// Authentication, and access to data is decided by the security rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirebaseConfig {
    api_key: String,
    database_url: String,
}

/// A Firebase Authentication REST call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCall {
    /// Create an account with an email address and password.
    SignUp,
    /// Sign in with an email address and password.
    SignIn,
    /// Send a verification or password-reset email.
    SendCode,
    /// Read the account, for example to see whether the email is verified.
    Lookup,
    /// Delete the signed-in account.
    Delete,
    /// Change the signed-in account, here its password.
    Update,
}

/// Fewest characters Hermes takes for a new Hermes password. Firebase itself
/// takes 6 unless the project's password policy asks for more.
pub const MIN_PASSWORD_CHARS: usize = 12;

/// Checks a new Hermes password before it is sent: at least
/// [`MIN_PASSWORD_CHARS`] characters, not only spaces, and not the
/// `current` one. Errors never repeat the password.
pub fn check_new_password(new: &str, current: Option<&str>) -> Result<()> {
    if new.trim().is_empty() || new.chars().count() < MIN_PASSWORD_CHARS {
        bail!("a Hermes password needs at least {MIN_PASSWORD_CHARS} characters; a few words in a row are fine");
    }
    if current == Some(new) {
        bail!("the new Hermes password must differ from the current one");
    }
    Ok(())
}

impl FirebaseConfig {
    /// Checks and stores the project's Web API key and Realtime Database URL.
    ///
    /// The URL must use HTTPS and a Firebase database host
    /// (`*.firebasedatabase.app` or `*.firebaseio.com`); a trailing `/` is dropped.
    pub fn new(api_key: &str, database_url: &str) -> Result<Self> {
        let api_key = api_key.trim();
        if api_key.is_empty() || !api_key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
            bail!("the Firebase Web API key is empty or contains unexpected characters");
        }
        let database_url = database_url.trim().trim_end_matches('/');
        let Some(host) = database_url.strip_prefix("https://") else {
            bail!("the Firebase database URL must start with https://");
        };
        let firebase_host = [".firebasedatabase.app", ".firebaseio.com"]
            .iter()
            .any(|suffix| host.ends_with(suffix) && host.len() > suffix.len());
        // Only characters of a host name: `\` and others end the host for an
        // HTTP client, which would send the sign-in somewhere else.
        if !firebase_host || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.')) {
            bail!("{database_url} is not a Firebase Realtime Database URL");
        }
        Ok(Self { api_key: api_key.to_owned(), database_url: database_url.to_owned() })
    }

    /// URL of a Firebase Authentication call.
    pub fn auth_url(&self, call: AuthCall) -> String {
        let method = match call {
            AuthCall::SignUp => "signUp",
            AuthCall::SignIn => "signInWithPassword",
            AuthCall::SendCode => "sendOobCode",
            AuthCall::Lookup => "lookup",
            AuthCall::Delete => "delete",
            AuthCall::Update => "update",
        };
        format!("{AUTH_BASE}:{method}?key={}", self.api_key)
    }

    /// URL that exchanges a refresh token for a new ID token.
    pub fn refresh_url(&self) -> String {
        format!("{TOKEN_URL}?key={}", self.api_key)
    }

    /// REST URL of a database location (`path` without a leading `/`),
    /// authenticated with `id_token`. An empty path is the database root.
    ///
    /// Each part of the path is percent-encoded. Other people choose the IDs
    /// of messages they send, and a `?` in one would otherwise end the path.
    pub fn data_url(&self, path: &str, id_token: &str) -> String {
        let path: Vec<String> = path.trim_matches('/').split('/').map(encode_key).collect();
        format!("{}/{}.json?auth={}", self.database_url, path.join("/"), percent_encode(id_token))
    }

    /// Like [`FirebaseConfig::data_url`], asking only for the keys of the
    /// location's children (each mapped to `true`), not their contents.
    pub fn shallow_url(&self, path: &str, id_token: &str) -> String {
        format!("{}&shallow=true", self.data_url(path, id_token))
    }

    /// Like [`FirebaseConfig::data_url`], for a location whose children are
    /// ordered by key and limited by `query`.
    pub fn query_url(&self, path: &str, id_token: &str, query: &KeyQuery) -> String {
        let mut url = format!("{}&orderBy=%22%24key%22", self.data_url(path, id_token));
        if let Some(start) = &query.start_at {
            url.push_str(&format!("&startAt=%22{}%22", percent_encode(start)));
        }
        if let Some(count) = query.limit_to_first {
            url.push_str(&format!("&limitToFirst={count}"));
        }
        url
    }
}

/// Which children of a location to read, by key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyQuery {
    /// Only children whose key is this one or later.
    pub start_at: Option<String>,
    /// Only the first this many children.
    pub limit_to_first: Option<usize>,
}

/// Returns the Firebase settings to use: values from the settings file, or
/// else the ones built into the binary. `None` when neither gives both.
pub fn resolve_config(
    api_key: Option<&str>,
    database_url: Option<&str>,
    built_in: (Option<&str>, Option<&str>),
) -> Option<Result<FirebaseConfig>> {
    let api_key = api_key.or(built_in.0).filter(|key| !key.trim().is_empty())?;
    let database_url = database_url.or(built_in.1).filter(|url| !url.trim().is_empty())?;
    Some(FirebaseConfig::new(api_key, database_url))
}

/// Percent-encodes everything but unreserved URL characters.
fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// Percent-encodes a database key for a URL path, leaving the `,` and `@` of
/// address keys readable.
fn encode_key(key: &str) -> String {
    percent_encode(key).replace("%2C", ",").replace("%40", "@")
}

/// Body of a sign-up or password sign-in request.
pub fn credentials_body(email: &str, password: &str) -> Value {
    json!({ "email": email, "password": password, "returnSecureToken": true })
}

/// Body of a request for a verification email to the signed-in user.
pub fn verification_body(id_token: &str) -> Value {
    json!({ "requestType": "VERIFY_EMAIL", "idToken": id_token })
}

/// Body of a request for a password-reset email.
pub fn password_reset_body(email: &str) -> Value {
    json!({ "requestType": "PASSWORD_RESET", "email": email })
}

/// Body of a request that gives the signed-in user a new password. Firebase
/// then ends every other sign-in of the account and answers with new tokens.
pub fn password_change_body(id_token: &str, password: &str) -> Value {
    json!({ "idToken": id_token, "password": password, "returnSecureToken": true })
}

/// Body of an account lookup for the signed-in user.
pub fn lookup_body(id_token: &str) -> Value {
    json!({ "idToken": id_token })
}

/// Form body that exchanges a refresh token for a new ID token.
pub fn refresh_form(refresh_token: &str) -> String {
    format!("grant_type=refresh_token&refresh_token={}", percent_encode(refresh_token))
}

/// Tokens returned when signing in, signing up or refreshing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tokens {
    /// The user ID.
    pub uid: String,
    /// Proves who the user is to the database; expires after `expires_in` seconds.
    pub id_token: String,
    /// Gets new ID tokens; kept in the keyring.
    pub refresh_token: String,
    pub expires_in: u64,
}

impl Tokens {
    /// Puts the fields of a reply together, refusing one that lacks any.
    fn checked(uid: String, id_token: String, refresh_token: String, expires_in: &str) -> Result<Self> {
        if !is_uid(&uid) || id_token.is_empty() || refresh_token.is_empty() {
            bail!("Firebase Authentication sent an incomplete reply");
        }
        Ok(Self { uid, id_token, refresh_token, expires_in: expires_in.parse()? })
    }
}

/// Reports whether `text` can be a user ID, which is used as a database key.
pub fn is_uid(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(|c| c.is_control() || matches!(c, '/' | '.' | '$' | '#' | '[' | ']'))
}

/// Reads the reply to a sign-up or sign-in request.
pub fn parse_sign_in(body: &str) -> Result<Tokens> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Reply {
        local_id: String,
        id_token: String,
        refresh_token: String,
        expires_in: String,
    }
    let reply: Reply = serde_json::from_str(body)?;
    Tokens::checked(reply.local_id, reply.id_token, reply.refresh_token, &reply.expires_in)
}

/// Reads the reply to a token refresh, which uses different field names.
pub fn parse_refresh(body: &str) -> Result<Tokens> {
    #[derive(Deserialize)]
    struct Reply {
        user_id: String,
        id_token: String,
        refresh_token: String,
        expires_in: String,
    }
    let reply: Reply = serde_json::from_str(body)?;
    Tokens::checked(reply.user_id, reply.id_token, reply.refresh_token, &reply.expires_in)
}

/// Reads whether the signed-in user's email is verified from a lookup reply.
pub fn parse_email_verified(body: &str) -> Result<bool> {
    let reply: Value = serde_json::from_str(body)?;
    Ok(reply["users"][0]["emailVerified"].as_bool().unwrap_or(false))
}

/// A Firebase Authentication error, from the `error.message` of a failed reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Signing up with an address that already has an account.
    EmailExists,
    /// Wrong password, or no account for the address.
    BadCredentials,
    /// The password is too short.
    WeakPassword,
    /// Email and password sign-in is not turned on for the project.
    SignInOff,
    /// Too many attempts; Firebase blocks the address for a while.
    TooManyAttempts,
    /// The refresh token was revoked or the account changed; sign in again.
    SignInAgain,
    /// The sign-in is too old for this request (deleting the account); sign in again.
    SignInTooOld,
    /// The account was disabled in the Firebase console.
    Disabled,
    /// Anything else, with Firebase's code.
    Other(String),
}

impl AuthError {
    /// Reads the error from the body of a failed reply.
    pub fn from_reply(body: &str) -> AuthError {
        let code = serde_json::from_str::<Value>(body)
            .ok()
            .and_then(|reply| reply["error"]["message"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "UNKNOWN".to_owned());
        // Some codes carry details after a colon, for example WEAK_PASSWORD.
        let name = code.split([' ', ':']).next().unwrap_or_default();
        match name {
            "EMAIL_EXISTS" => AuthError::EmailExists,
            "EMAIL_NOT_FOUND" | "INVALID_PASSWORD" | "INVALID_LOGIN_CREDENTIALS" => AuthError::BadCredentials,
            "WEAK_PASSWORD" => AuthError::WeakPassword,
            "OPERATION_NOT_ALLOWED" | "PASSWORD_LOGIN_DISABLED" => AuthError::SignInOff,
            "TOO_MANY_ATTEMPTS_TRY_LATER" => AuthError::TooManyAttempts,
            "TOKEN_EXPIRED" | "INVALID_REFRESH_TOKEN" | "USER_NOT_FOUND" | "INVALID_ID_TOKEN" => AuthError::SignInAgain,
            "USER_DISABLED" => AuthError::Disabled,
            "CREDENTIAL_TOO_OLD_LOGIN_AGAIN" => AuthError::SignInTooOld,
            _ => AuthError::Other(code),
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            AuthError::EmailExists => "this address already has a Hermes account",
            AuthError::BadCredentials => "wrong address or Hermes password",
            AuthError::WeakPassword => "the password is too weak; use at least 12 characters",
            AuthError::SignInOff => "email and password sign-in is turned off for the Hermes Firebase project",
            AuthError::TooManyAttempts => "too many attempts; wait a while and try again",
            AuthError::SignInAgain => "the saved sign-in is no longer valid; run `hermes setup --firebase` again",
            AuthError::Disabled => "this Hermes account has been disabled",
            AuthError::SignInTooOld => "the sign-in is too old for this; sign in again with the Hermes password",
            AuthError::Other(code) => return write!(f, "Firebase Authentication refused the request ({code})"),
        };
        f.write_str(text)
    }
}

impl std::error::Error for AuthError {}

/// Returns the database key for an address: the address without a plus tag,
/// in lower case, with `.` written as `,` (keys may not contain `.`).
///
/// Addresses containing characters that keys cannot hold (`$ # [ ] /` or
/// control characters) are refused.
pub fn email_key(address: &str) -> Result<String> {
    crate::config::validate_address(address.trim())?;
    let base = base_address(address);
    if base.chars().any(|c| c.is_control() || matches!(c, '$' | '#' | '[' | ']' | '/')) {
        bail!("{base} contains characters that Firebase cannot store in a key");
    }
    Ok(base.replace('.', ","))
}

/// Builds a push ID from a time in milliseconds and 12 random bytes.
///
/// Like the IDs Firebase clients create, it is 20 characters long, starts
/// with the time, and sorts in the order the IDs were made.
pub fn push_id(millis: u64, random: [u8; 12]) -> String {
    let mut id = String::with_capacity(20);
    // Eight characters of six bits each hold the time, most significant first.
    for shift in (0..8).rev() {
        id.push(PUSH_CHARS[((millis >> (shift * 6)) & 63) as usize] as char);
    }
    for byte in random {
        id.push(PUSH_CHARS[(byte & 63) as usize] as char);
    }
    id
}

/// A message as stored in the Realtime Database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    /// The sender's user ID; the rules check it against the signed-in user.
    pub from: String,
    /// The sender's address in lower case; also checked by the rules.
    pub from_email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    /// Every recipient's address, so group messages can be shown as such.
    pub to: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub body: String,
    /// Milliseconds since 1970, set by the database server when written.
    #[serde(default)]
    pub sent_at: i64,
    /// `chat`, `invite` or `accept`.
    pub kind: String,
    /// Whether the message was encrypted on the way. Noted on this computer
    /// for the history; what a received message says about itself is dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<Protection>,
}

impl Envelope {
    /// The JSON written for this message, with `sentAt` left for the server
    /// to fill in, so the time cannot be forged by the sender's clock.
    pub fn write_value(&self) -> Value {
        let sent = Envelope { protection: None, ..self.clone() };
        let mut value = serde_json::to_value(sent).expect("an envelope always serialises");
        value["sentAt"] = json!({ ".sv": "timestamp" });
        value
    }

    /// The message as the rest of Hermes sees it. Unknown kinds read as chat,
    /// and a time outside 1970 to 9999 as unknown.
    pub fn to_chat_message(&self, id: &str) -> ChatMessage {
        let date = (1..=MAX_SENT_AT)
            .contains(&self.sent_at)
            .then(|| mail_parser::DateTime::from_timestamp(self.sent_at / 1000).to_rfc3339());
        ChatMessage {
            from: self.from_email.clone(),
            from_name: self.from_name.clone(),
            to: self.to.clone(),
            group: self.group.as_deref().and_then(|group| crate::contacts::validate_nickname(group).ok()),
            body: self.body.clone(),
            message_id: Some(id.to_owned()),
            in_reply_to: None,
            date,
            hermes: true,
            kind: Kind::from_header(&self.kind),
            key: None,
            protection: self.protection,
            sender_unverified: false,
        }
    }
}

/// The name a [`Kind`] has in the database.
pub fn kind_name(kind: Kind) -> &'static str {
    kind.header_value().unwrap_or("chat")
}

/// Builds the multi-path update that delivers `envelope` as `id` into each
/// recipient's inbox. An invitation goes under the sender's user ID instead,
/// the one place the rules give each sender.
pub fn fan_out(envelope: &Envelope, id: &str, recipient_uids: &[String]) -> Value {
    let id = if envelope.kind == kind_name(Kind::Invite) { &envelope.from } else { id };
    let value = envelope.write_value();
    Value::Object(recipient_uids.iter().map(|uid| (format!("inbox/{uid}/{id}"), value.clone())).collect())
}

/// Builds the multi-path update that delivers as `id` a different envelope to
/// each recipient, given with their user IDs.
pub fn fan_out_each(envelopes: &[(String, Envelope)], id: &str) -> Value {
    Value::Object(envelopes.iter().map(|(uid, envelope)| (format!("inbox/{uid}/{id}"), envelope.write_value())).collect())
}

/// Builds the multi-path update that deletes `ids` from a folder of `uid`.
pub fn deletion(folder: &str, uid: &str, ids: &[String]) -> Value {
    Value::Object(ids.iter().map(|id| (format!("{folder}/{uid}/{id}"), Value::Null)).collect())
}

/// The messages in a folder or a page of one. Entries that do not read as a
/// message are left out.
pub fn messages(entries: Value) -> Vec<(String, Envelope)> {
    let Value::Object(entries) = entries else { return Vec::new() };
    entries.into_iter().filter_map(|(id, entry)| Some((id, serde_json::from_value(entry).ok()?))).collect()
}

/// One server-sent event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
}

/// Splits a server-sent event stream into events as chunks of it arrive.
#[derive(Debug, Default)]
pub struct SseParser {
    pending: String,
}

impl SseParser {
    /// Adds a chunk of the stream and returns the events it completed.
    /// Partial events are kept until the rest arrives.
    pub fn feed(&mut self, chunk: &str) -> Vec<SseEvent> {
        self.pending.push_str(chunk);
        // Done on what is pending, not on the chunk, because a chunk can end
        // between the two characters of a line break.
        if self.pending.contains("\r\n") {
            self.pending = self.pending.replace("\r\n", "\n");
        }
        let mut events = Vec::new();
        while let Some(end) = self.pending.find("\n\n") {
            let block: String = self.pending.drain(..end + 2).collect();
            let mut event = String::new();
            let mut data: Vec<&str> = Vec::new();
            for line in block.lines() {
                if let Some(value) = line.strip_prefix("event:") {
                    event = value.trim().to_owned();
                } else if let Some(value) = line.strip_prefix("data:") {
                    data.push(value.strip_prefix(' ').unwrap_or(value));
                }
            }
            // A block with neither field, such as a comment, is not an event.
            if !event.is_empty() || !data.is_empty() {
                events.push(SseEvent { event, data: data.join("\n") });
            }
        }
        events
    }
}

/// What an event on a streamed inbox means for Hermes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamChange {
    /// Messages added or changed, with their IDs, oldest first.
    Messages(Vec<(String, Envelope)>),
    /// The server is checking that the connection is alive.
    KeepAlive,
    /// The rules no longer allow reading the location.
    Cancelled,
    /// The ID token expired; sign in again and reopen the stream.
    AuthRevoked,
    /// Anything else, such as a deletion; nothing to show.
    Ignored,
}

/// Interprets one event of a streamed `/inbox/<uid>` location.
///
/// Entries that do not parse as a message are skipped rather than failing
/// the whole event.
pub fn stream_change(event: &SseEvent) -> Result<StreamChange> {
    match event.event.as_str() {
        "put" | "patch" => {}
        "keep-alive" => return Ok(StreamChange::KeepAlive),
        "cancel" => return Ok(StreamChange::Cancelled),
        "auth_revoked" => return Ok(StreamChange::AuthRevoked),
        _ => return Ok(StreamChange::Ignored),
    }
    #[derive(Deserialize)]
    struct Update {
        path: String,
        data: Value,
    }
    let update: Update = serde_json::from_str(&event.data)?;
    let mut found: Vec<(String, Envelope)> = match (update.path.trim_matches('/'), update.data) {
        (_, Value::Null) => Vec::new(),
        // The whole inbox, or several messages at once: a map of ID to message.
        ("", entries @ Value::Object(_)) => messages(entries),
        // One message at its own path. Deeper paths are changes to a field.
        (id, entry) if !id.contains('/') => {
            serde_json::from_value(entry).ok().map(|envelope| (id.to_owned(), envelope)).into_iter().collect()
        }
        _ => Vec::new(),
    };
    if found.is_empty() {
        return Ok(StreamChange::Ignored);
    }
    // Push IDs sort by creation time.
    found.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(StreamChange::Messages(found))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> FirebaseConfig {
        FirebaseConfig::new("AIzaTestKey", "https://hermes-chat-default-rtdb.asia-southeast1.firebasedatabase.app/").unwrap()
    }

    fn envelope() -> Envelope {
        Envelope {
            from: "uid-alice".into(),
            from_email: "alice@example.com".into(),
            from_name: Some("Alice".into()),
            to: vec!["bob@example.com".into()],
            group: None,
            body: "hello".into(),
            sent_at: 1_797_500_000_000,
            kind: "chat".into(),
            protection: None,
        }
    }

    #[test]
    fn config_needs_https_and_a_firebase_host() {
        assert!(FirebaseConfig::new("key", "https://x-default-rtdb.europe-west1.firebasedatabase.app").is_ok());
        assert!(FirebaseConfig::new("key", "https://x.firebaseio.com").is_ok());
        for bad in [
            "http://x-default-rtdb.firebasedatabase.app",
            "https://example.com",
            "https://firebasedatabase.app.example.com",
            "x.firebaseio.com",
        ] {
            assert!(FirebaseConfig::new("key", bad).is_err(), "{bad} should be refused");
        }
        assert!(FirebaseConfig::new("", "https://x.firebaseio.com").is_err());
        assert!(FirebaseConfig::new("two words", "https://x.firebaseio.com").is_err());
    }

    #[test]
    fn urls_use_https_endpoints() {
        let config = config();
        assert_eq!(
            config.auth_url(AuthCall::SignIn),
            "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=AIzaTestKey"
        );
        assert!(config.auth_url(AuthCall::SignUp).contains("accounts:signUp?key="));
        assert!(config.auth_url(AuthCall::SendCode).contains("accounts:sendOobCode?key="));
        assert!(config.auth_url(AuthCall::Lookup).contains("accounts:lookup?key="));
        assert!(config.auth_url(AuthCall::Delete).contains("accounts:delete?key="));
        assert!(config.shallow_url("inbox/u1", "T").ends_with("/inbox/u1.json?auth=T&shallow=true"));
        assert_eq!(config.refresh_url(), "https://securetoken.googleapis.com/v1/token?key=AIzaTestKey");
        assert_eq!(
            config.data_url("inbox/uid-bob", "TOKEN"),
            "https://hermes-chat-default-rtdb.asia-southeast1.firebasedatabase.app/inbox/uid-bob.json?auth=TOKEN"
        );
        assert_eq!(
            config.data_url("", "TOKEN"),
            "https://hermes-chat-default-rtdb.asia-southeast1.firebasedatabase.app/.json?auth=TOKEN"
        );
    }

    #[test]
    fn email_keys_drop_dots_plus_tags_and_case() {
        assert_eq!(email_key("Erin.K+hermes@Example.com").unwrap(), "erin,k@example,com");
        assert_eq!(email_key("bob@example.com").unwrap(), "bob@example,com");
        for bad in ["a$b@example.com", "a#b@example.com", "a[b]@example.com", "a/b@example.com", "not-an-address"] {
            assert!(email_key(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn push_ids_are_twenty_characters_and_sort_by_time() {
        let early = push_id(1_797_500_000_000, [0; 12]);
        let later = push_id(1_797_500_000_001, [0; 12]);
        let much_later = push_id(1_897_500_000_000, [255; 12]);
        assert_eq!(early.len(), 20);
        assert!(early < later && later < much_later, "{early} {later} {much_later}");
        assert!(early.bytes().all(|byte| PUSH_CHARS.contains(&byte)));
        assert_ne!(push_id(5, [1; 12]), push_id(5, [2; 12]), "random part differs");
        assert_eq!(&push_id(0, [0; 12])[..8], "--------");
    }

    #[test]
    fn written_messages_leave_the_time_to_the_server() {
        let value = envelope().write_value();
        assert_eq!(value["sentAt"], json!({ ".sv": "timestamp" }));
        assert_eq!(value["fromEmail"], "alice@example.com");
        assert_eq!(value["kind"], "chat");
        assert!(value.get("group").is_none(), "absent fields are not written");
        let noted = Envelope { protection: Some(Protection::Sealed), ..envelope() };
        assert_eq!(noted.write_value(), value, "a note for this computer stays here");
    }

    #[test]
    fn stored_messages_read_as_chat_messages() {
        let mut stored = envelope();
        stored.group = Some("team".into());
        let message = stored.to_chat_message("-Nabc");
        assert_eq!(message.from, "alice@example.com");
        assert_eq!(message.from_name.as_deref(), Some("Alice"));
        assert_eq!(message.to, vec!["bob@example.com".to_owned()]);
        assert_eq!(message.group.as_deref(), Some("team"));
        assert_eq!(message.body, "hello");
        assert_eq!(message.message_id.as_deref(), Some("-Nabc"));
        assert!(message.hermes);
        assert_eq!(message.kind, Kind::Chat);
        assert_eq!(message.date.as_deref(), Some("2026-12-17T09:33:20Z"));

        stored.kind = "invite".into();
        assert_eq!(stored.to_chat_message("x").kind, Kind::Invite);
        stored.kind = "reaction".into();
        assert_eq!(stored.to_chat_message("x").kind, Kind::Chat);
        stored.group = Some("not a valid name!".into());
        assert_eq!(stored.to_chat_message("x").group, None, "group names are checked as in mail");
    }

    #[test]
    fn kind_names_match_the_rules() {
        assert_eq!(kind_name(Kind::Chat), "chat");
        assert_eq!(kind_name(Kind::Invite), "invite");
        assert_eq!(kind_name(Kind::Accept), "accept");
    }

    #[test]
    fn fan_out_reaches_every_inbox_and_nothing_else() {
        let update = fan_out(&envelope(), "-Nid", &["uid-bob".to_owned(), "uid-carol".to_owned()]);
        let paths: Vec<&str> = update.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(paths, vec!["inbox/uid-bob/-Nid", "inbox/uid-carol/-Nid"]);
        for path in paths {
            assert_eq!(update[path], envelope().write_value(), "{path}");
        }
        let invite = Envelope { kind: "invite".into(), ..envelope() };
        let update = fan_out(&invite, "-Nid", &["uid-bob".to_owned()]);
        assert_eq!(update, json!({ "inbox/uid-bob/uid-alice": invite.write_value() }), "one place for each sender");
    }

    #[test]
    fn deletions_name_each_message_and_never_a_folder() {
        assert_eq!(
            deletion("inbox", "u1", &["-Na".into(), "odd ?id".into()]),
            json!({ "inbox/u1/-Na": null, "inbox/u1/odd ?id": null })
        );
        assert_eq!(deletion("inbox", "u1", &[]), json!({}));
    }

    #[test]
    fn events_are_split_across_chunks() {
        let mut parser = SseParser::default();
        assert_eq!(parser.feed("event: put\r\ndata: {\"path\":"), vec![]);
        let events = parser.feed("\"/\",\"data\":null}\r\n\r\nevent: keep-alive\ndata: null\n\n: comment\n\nevent: pa");
        assert_eq!(
            events,
            vec![
                SseEvent { event: "put".into(), data: "{\"path\":\"/\",\"data\":null}".into() },
                SseEvent { event: "keep-alive".into(), data: "null".into() },
            ]
        );
        assert_eq!(parser.feed("tch\ndata: a\ndata: b\n\n"), vec![SseEvent { event: "patch".into(), data: "a\nb".into() }]);
    }

    fn event(kind: &str, data: Value) -> SseEvent {
        SseEvent { event: kind.into(), data: data.to_string() }
    }

    #[test]
    fn the_first_snapshot_lists_messages_oldest_first() {
        let mut second = envelope();
        second.body = "second".into();
        let snapshot = event(
            "put",
            json!({ "path": "/", "data": { "-Nb": second.clone(), "-Na": envelope(), "-Nbad": { "nope": 1 } } }),
        );
        assert_eq!(
            stream_change(&snapshot).unwrap(),
            StreamChange::Messages(vec![("-Na".into(), envelope()), ("-Nb".into(), second)])
        );
    }

    #[test]
    fn a_new_message_arrives_at_its_own_path() {
        let added = event("put", json!({ "path": "/-Nc", "data": envelope() }));
        assert_eq!(stream_change(&added).unwrap(), StreamChange::Messages(vec![("-Nc".into(), envelope())]));
        let patched = event("patch", json!({ "path": "/", "data": { "-Nd": envelope() } }));
        assert_eq!(stream_change(&patched).unwrap(), StreamChange::Messages(vec![("-Nd".into(), envelope())]));
    }

    #[test]
    fn other_events_are_recognised() {
        assert_eq!(stream_change(&event("put", json!({ "path": "/-Nc", "data": null }))).unwrap(), StreamChange::Ignored);
        assert_eq!(stream_change(&event("put", json!({ "path": "/", "data": null }))).unwrap(), StreamChange::Ignored);
        assert_eq!(stream_change(&event("keep-alive", Value::Null)).unwrap(), StreamChange::KeepAlive);
        assert_eq!(stream_change(&event("cancel", Value::Null)).unwrap(), StreamChange::Cancelled);
        assert_eq!(stream_change(&event("auth_revoked", json!("expired"))).unwrap(), StreamChange::AuthRevoked);
        assert!(stream_change(&SseEvent { event: "put".into(), data: "not json".into() }).is_err());
    }

    #[test]
    fn queries_order_by_key_and_encode_their_values() {
        let config = config();
        let query = KeyQuery { start_at: Some("-Nab c".into()), limit_to_first: Some(20) };
        assert_eq!(
            config.query_url("inbox/u1", "T", &query),
            "https://hermes-chat-default-rtdb.asia-southeast1.firebasedatabase.app/inbox/u1.json?auth=T\
             &orderBy=%22%24key%22&startAt=%22-Nab%20c%22&limitToFirst=20"
        );
        let first = KeyQuery { limit_to_first: Some(1), ..KeyQuery::default() };
        assert!(config.query_url("inbox/u1", "T", &first).ends_with("orderBy=%22%24key%22&limitToFirst=1"));
        assert_eq!(percent_encode("a b\"/+"), "a%20b%22%2F%2B");
    }

    #[test]
    fn settings_override_the_built_in_values() {
        const URL: &str = "https://x-default-rtdb.asia-southeast1.firebasedatabase.app";
        let built_in = (Some("BuiltInKey"), Some(URL));
        assert_eq!(resolve_config(None, None, built_in).unwrap().unwrap().api_key, "BuiltInKey");
        assert_eq!(resolve_config(Some("Mine"), None, built_in).unwrap().unwrap().api_key, "Mine");
        assert!(resolve_config(None, None, (None, None)).is_none(), "no Firebase at all");
        assert!(resolve_config(Some("Mine"), None, (None, None)).is_none(), "both values are needed");
        assert!(resolve_config(Some("Mine"), Some("http://insecure.firebaseio.com"), (None, None)).unwrap().is_err());
    }

    #[test]
    fn auth_request_bodies() {
        assert_eq!(
            credentials_body("a@example.com", "pw"),
            json!({ "email": "a@example.com", "password": "pw", "returnSecureToken": true })
        );
        assert_eq!(verification_body("T"), json!({ "requestType": "VERIFY_EMAIL", "idToken": "T" }));
        assert_eq!(
            password_reset_body("a@example.com"),
            json!({ "requestType": "PASSWORD_RESET", "email": "a@example.com" })
        );
        assert_eq!(lookup_body("T"), json!({ "idToken": "T" }));
        assert_eq!(refresh_form("AB-c/d="), "grant_type=refresh_token&refresh_token=AB-c%2Fd%3D");
    }

    #[test]
    fn sign_in_and_refresh_replies_are_read() {
        let sign_in = r#"{"kind":"identitytoolkit#VerifyPasswordResponse","localId":"u1","email":"a@example.com",
            "idToken":"ID","refreshToken":"RT","expiresIn":"3600","registered":true}"#;
        let tokens = Tokens { uid: "u1".into(), id_token: "ID".into(), refresh_token: "RT".into(), expires_in: 3600 };
        assert_eq!(parse_sign_in(sign_in).unwrap(), tokens);
        let refresh = r#"{"expires_in":"3600","token_type":"Bearer","refresh_token":"RT","id_token":"ID",
            "user_id":"u1","project_id":"611249775744"}"#;
        assert_eq!(parse_refresh(refresh).unwrap(), tokens);
        assert!(parse_sign_in("{}").is_err());
    }

    #[test]
    fn lookup_reports_verification() {
        assert!(parse_email_verified(r#"{"users":[{"localId":"u1","emailVerified":true}]}"#).unwrap());
        assert!(!parse_email_verified(r#"{"users":[{"localId":"u1","emailVerified":false}]}"#).unwrap());
        assert!(!parse_email_verified(r#"{"users":[{"localId":"u1"}]}"#).unwrap());
    }

    #[test]
    fn new_passwords_need_twelve_characters_and_a_change() {
        assert!(check_new_password("correct horse", None).is_ok());
        assert!(check_new_password("twelve chars", None).is_ok(), "exactly 12");
        let short = format!("{:#}", check_new_password("eleven char", None).unwrap_err());
        assert!(short.contains("at least 12 characters"), "{short}");
        assert!(check_new_password("ŵŵŵŵŵŵŵŵŵŵŵŵ", None).is_ok(), "characters, not bytes");
        assert!(check_new_password("            ", None).is_err(), "spaces only");
        let same = format!("{:#}", check_new_password("correct horse", Some("correct horse")).unwrap_err());
        assert!(same.contains("differ"), "{same}");
        assert!(!same.contains("correct horse"), "the password is not repeated: {same}");
    }

    #[test]
    fn password_change_request() {
        assert!(config().auth_url(AuthCall::Update).contains("accounts:update?key="));
        assert_eq!(
            password_change_body("ID", "new password here"),
            json!({ "idToken": "ID", "password": "new password here", "returnSecureToken": true })
        );
        assert!(AuthError::WeakPassword.to_string().contains("12"));
    }

    #[test]
    fn auth_errors_are_explained() {
        let reply = |code: &str| format!(r#"{{"error":{{"code":400,"message":"{code}","errors":[]}}}}"#);
        assert_eq!(AuthError::from_reply(&reply("EMAIL_EXISTS")), AuthError::EmailExists);
        assert_eq!(AuthError::from_reply(&reply("INVALID_LOGIN_CREDENTIALS")), AuthError::BadCredentials);
        assert_eq!(
            AuthError::from_reply(&reply("WEAK_PASSWORD : Password should be at least 6 characters")),
            AuthError::WeakPassword
        );
        assert_eq!(AuthError::from_reply(&reply("OPERATION_NOT_ALLOWED")), AuthError::SignInOff);
        assert_eq!(AuthError::from_reply(&reply("INVALID_REFRESH_TOKEN")), AuthError::SignInAgain);
        assert_eq!(AuthError::from_reply(&reply("CREDENTIAL_TOO_OLD_LOGIN_AGAIN")), AuthError::SignInTooOld);
        assert_eq!(AuthError::from_reply("not json"), AuthError::Other("UNKNOWN".into()));
        assert!(AuthError::SignInAgain.to_string().contains("hermes setup --firebase"));
        assert!(AuthError::Other("QUOTA".into()).to_string().contains("QUOTA"));
    }

    #[test]
    fn config_refuses_hosts_that_only_look_like_firebase() {
        // HTTP clients read `\` as `/`, so the first one would go to example.com.
        for bad in [
            "https://example.com\\.firebaseio.com",
            "https://user:pw@x.firebaseio.com",
            "https://example.com/.firebaseio.com",
            "https://example.com?.firebaseio.com",
            "https://example.com#.firebaseio.com",
            "https://example.com%2F.firebaseio.com",
            "https://exa mple.firebaseio.com",
            "https://x.firebaseio.com:8443",
            "https://.firebaseio.com",
            "HTTPS://x.firebaseio.com",
            "https://",
        ] {
            assert!(FirebaseConfig::new("key", bad).is_err(), "{bad} should be refused");
        }
        for key in ["key&x=1", "key#", "key?", "kéy", "  "] {
            assert!(FirebaseConfig::new(key, "https://x.firebaseio.com").is_err(), "{key:?} should be refused");
        }
    }

    #[test]
    fn database_paths_cannot_change_the_request() {
        let config = config();
        // Message IDs are chosen by the sender, so they can hold anything a
        // Firebase key can, including characters that end a URL path.
        let url = config.data_url("inbox/u1/x?print=silent&y#z %2e", "T");
        let path = url.strip_prefix("https://hermes-chat-default-rtdb.asia-southeast1.firebasedatabase.app/").unwrap();
        assert_eq!(path, "inbox/u1/x%3Fprint%3Dsilent%26y%23z%20%252e.json?auth=T");
        assert!(config.data_url("emailToUid/a,b@example,com", "T").contains("/emailToUid/a,b@example,com.json?"));
    }

    #[test]
    fn hostile_addresses_make_no_database_key() {
        for bad in ["", " ", "@", "a@", "@b.c", "a@@b.c", "a\u{0}b@example.com", "a\u{1b}[2J@example.com", "+tag@example.com"] {
            assert!(email_key(bad).is_err(), "{bad:?} should be refused");
        }
    }

    #[test]
    fn events_survive_any_split_of_the_stream() {
        for newline in ["\n", "\r\n"] {
            let stream = ["event: put", "data: {\"a\":1}", "", "event: keep-alive", "data: null", "", ""].join(newline);
            let expected = SseParser::default().feed(&stream);
            assert_eq!(expected.len(), 2);
            for size in 1..stream.len() {
                let mut parser = SseParser::default();
                let mut events = Vec::new();
                for at in (0..stream.len()).step_by(size) {
                    events.extend(parser.feed(&stream[at..(at + size).min(stream.len())]));
                }
                assert_eq!(events, expected, "{newline:?} in pieces of {size}");
            }
        }
    }

    #[test]
    fn malformed_messages_are_skipped_and_the_good_one_kept() {
        let altered = |field: &str, value: Value| {
            let mut stored = serde_json::to_value(envelope()).unwrap();
            stored[field] = value;
            stored
        };
        let snapshot = event(
            "put",
            json!({ "path": "/", "data": {
                "-Na": altered("body", json!(["not", "text"])),
                "-Nb": altered("fromEmail", Value::Null),
                "-Nc": altered("to", json!("bob@example.com")),
                "-Nd": altered("sentAt", json!(1.5e300)),
                "-Ne": null, "-Nf": 7, "-Ng": [], "-Nh": "text",
                "-Ngood": envelope(),
            }}),
        );
        assert_eq!(stream_change(&snapshot).unwrap(), StreamChange::Messages(vec![("-Ngood".into(), envelope())]));
    }

    #[test]
    fn malformed_events_are_errors_or_ignored_but_never_messages() {
        for data in ["", "null", "[]", "7", "{}", r#"{"path":7,"data":{}}"#, r#"{"path":"/"#] {
            assert!(stream_change(&SseEvent { event: "put".into(), data: data.into() }).is_err(), "{data:?}");
        }
        for (path, data) in [("/", json!([envelope()])), ("/", json!("text")), ("/-Na/body", json!("edited")), ("//", json!(1))] {
            let change = stream_change(&event("put", json!({ "path": path, "data": data }))).unwrap();
            assert_eq!(change, StreamChange::Ignored, "{path}");
        }
        assert_eq!(stream_change(&event("surprise", json!({}))).unwrap(), StreamChange::Ignored);
    }

    #[test]
    fn impossible_times_do_not_break_a_message() {
        // Stored before 0.5.2, when the rules took any past time.
        for sent_at in [i64::MIN, i64::MIN + 1, -1, i64::MAX, 253_402_300_800_000] {
            let mut stored = envelope();
            stored.sent_at = sent_at;
            let message = stored.to_chat_message("-Na");
            assert_eq!(message.date, None, "{sent_at} is not a time a message can have");
            assert_eq!(message.body, "hello");
        }
    }

    #[test]
    fn sign_in_replies_with_missing_or_bad_fields_are_errors() {
        let good = json!({ "localId": "u1", "idToken": "ID", "refreshToken": "RT", "expiresIn": "3600" });
        assert!(parse_sign_in(&good.to_string()).is_ok());
        for field in ["localId", "idToken", "refreshToken", "expiresIn"] {
            let mut missing = good.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(parse_sign_in(&missing.to_string()).is_err(), "no {field}");
            let mut empty = good.clone();
            empty[field] = json!("");
            assert!(parse_sign_in(&empty.to_string()).is_err(), "empty {field}");
        }
        for expiry in ["-1", "soon", "1.5", "99999999999999999999999"] {
            let mut odd = good.clone();
            odd["expiresIn"] = json!(expiry);
            assert!(parse_sign_in(&odd.to_string()).is_err(), "expires in {expiry}");
        }
        for body in ["", "null", "[]", "<html>503</html>"] {
            assert!(parse_sign_in(body).is_err() && parse_refresh(body).is_err(), "{body:?}");
        }
        assert!(parse_refresh(r#"{"user_id":"","id_token":"ID","refresh_token":"RT","expires_in":"3600"}"#).is_err());
    }

    #[test]
    fn an_address_counts_as_verified_only_when_the_reply_says_true() {
        for body in [
            "{}",
            r#"{"users":[]}"#,
            r#"{"users":{}}"#,
            r#"{"users":[{"emailVerified":"true"}]}"#,
            r#"{"users":[{"emailVerified":1}]}"#,
        ] {
            assert!(!parse_email_verified(body).unwrap(), "{body}");
        }
        assert!(parse_email_verified("not json").is_err());
    }

    #[test]
    fn every_failure_that_needs_a_new_sign_in_is_recognised() {
        for code in ["TOKEN_EXPIRED", "INVALID_REFRESH_TOKEN", "USER_NOT_FOUND", "INVALID_ID_TOKEN"] {
            let reply = json!({ "error": { "message": code } }).to_string();
            assert_eq!(AuthError::from_reply(&reply), AuthError::SignInAgain, "{code}");
        }
        for odd in ["", "[]", r#"{"error":"text"}"#, r#"{"error":{"message":7}}"#, "<html></html>"] {
            assert_eq!(AuthError::from_reply(odd), AuthError::Other("UNKNOWN".into()), "{odd:?}");
        }
    }
}
