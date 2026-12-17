//! Firebase over HTTPS: signing in, sending, reading and watching.
//!
//! [`Auth`] talks to Firebase Authentication (sign-up, sign-in, the
//! verification email, token refresh). [`Cloud`] is a signed-in client of the
//! Realtime Database: it keeps a fresh ID token, finds other users by
//! address, records whom the user has accepted, sends messages into
//! recipients' inboxes, reads recent messages and streams the user's inbox.
//! Request URLs, bodies and replies are built and read in [`crate::firebase`].
//!
//! Every request goes over HTTPS with the same rustls settings as the mail
//! connections ([`crate::transport::tls_client_config`]); plain HTTP is
//! refused by the client itself.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use keyring::Entry;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Client, Method};
use serde_json::{Value, json};

use crate::config::base_address;
use crate::firebase::{
    self, AuthCall, AuthError, Envelope, FirebaseConfig, KeyQuery, SseParser, StreamChange, Tokens,
};
use crate::message::{ChatMessage, OutgoingMessage};
use crate::secrets;
use crate::watch::{Backoff, WatchEvent};

/// Upper bound for connecting and for each ordinary request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Firebase sends a keep-alive event about every 30 seconds on a stream, so
/// this long without any data means the connection is gone.
const STREAM_SILENCE: Duration = Duration::from_secs(90);
/// An ID token this close to expiring is renewed before it is used.
const TOKEN_MARGIN: Duration = Duration::from_secs(120);
/// Name shown for the Firebase inbox in the watch window.
const STREAM_NAME: &str = "your Hermes inbox";

/// Builds an HTTPS-only client. A streaming client has no overall time
/// limit, only a limit on silence between pieces of data.
fn http_client(streaming: bool) -> Result<Client> {
    let builder = Client::builder()
        .tls_backend_preconfigured(crate::transport::tls_client_config()?)
        .https_only(true)
        .connect_timeout(REQUEST_TIMEOUT);
    let builder = if streaming { builder.read_timeout(STREAM_SILENCE) } else { builder.timeout(REQUEST_TIMEOUT) };
    Ok(builder.build()?)
}

/// Firebase Authentication for one project.
pub struct Auth {
    http: Client,
    config: FirebaseConfig,
}

impl Auth {
    pub fn new(config: FirebaseConfig) -> Result<Self> {
        Ok(Self { http: http_client(false)?, config })
    }

    /// Sends one call and returns the reply body, or the [`AuthError`] it reports.
    async fn call(&self, call: AuthCall, body: Value) -> Result<String> {
        let response = self
            .http
            .post(self.config.auth_url(call))
            .json(&body)
            .send()
            .await
            .context("could not reach Firebase Authentication")?;
        let status = response.status();
        let text = response.text().await.context("could not read the reply of Firebase Authentication")?;
        if status.is_success() { Ok(text) } else { Err(AuthError::from_reply(&text).into()) }
    }

    /// Creates an account. Fails with [`AuthError::EmailExists`] if there is one.
    pub async fn sign_up(&self, email: &str, password: &str) -> Result<Tokens> {
        firebase::parse_sign_in(&self.call(AuthCall::SignUp, firebase::credentials_body(email, password)).await?)
    }

    /// Signs in to an existing account.
    pub async fn sign_in(&self, email: &str, password: &str) -> Result<Tokens> {
        firebase::parse_sign_in(&self.call(AuthCall::SignIn, firebase::credentials_body(email, password)).await?)
    }

    /// Asks Firebase to mail the user a link that verifies their address.
    pub async fn send_verification(&self, id_token: &str) -> Result<()> {
        self.call(AuthCall::SendCode, firebase::verification_body(id_token)).await.map(drop)
    }

    /// Asks Firebase to mail a password-reset link to `email`.
    pub async fn send_password_reset(&self, email: &str) -> Result<()> {
        self.call(AuthCall::SendCode, firebase::password_reset_body(email)).await.map(drop)
    }

    /// Reports whether the signed-in user has verified their address.
    pub async fn email_verified(&self, id_token: &str) -> Result<bool> {
        firebase::parse_email_verified(&self.call(AuthCall::Lookup, firebase::lookup_body(id_token)).await?)
    }

    /// Deletes the account the ID token belongs to. Fails with
    /// [`AuthError::SignInTooOld`] when the sign-in is not recent enough.
    pub async fn delete_account(&self, id_token: &str) -> Result<()> {
        self.call(AuthCall::Delete, firebase::lookup_body(id_token)).await.map(drop)
    }

    /// Exchanges a refresh token for a new ID token.
    pub async fn refresh(&self, refresh_token: &str) -> Result<Tokens> {
        let response = self
            .http
            .post(self.config.refresh_url())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(firebase::refresh_form(refresh_token))
            .send()
            .await
            .context("could not reach Firebase Authentication")?;
        let status = response.status();
        let text = response.text().await.context("could not read the reply of Firebase Authentication")?;
        if !status.is_success() {
            return Err(AuthError::from_reply(&text).into());
        }
        firebase::parse_refresh(&text)
    }
}

/// The signed-in state of a [`Cloud`].
struct Session {
    refresh_token: String,
    /// The current ID token and when it expires.
    id_token: Option<(String, Instant)>,
    /// The user ID, as reported with the last ID token. Taken from the token
    /// rather than from settings, so it always belongs to the signed-in user.
    uid: Option<String>,
}

/// A signed-in client of the Hermes Realtime Database.
pub struct Cloud {
    auth: Auth,
    stream_http: Client,
    config: FirebaseConfig,
    /// The user's address without a plus tag, in lower case.
    account: String,
    token_entry: Entry,
    // Locked only briefly, never across an `.await`.
    session: Mutex<Session>,
}

impl Cloud {
    /// Opens the client for `account` with the refresh token saved in the
    /// keyring for it. Returns `None` if no token is saved.
    pub fn open(config: FirebaseConfig, account: &str) -> Result<Option<Self>> {
        let token_entry = secrets::firebase_entry_for(account)?;
        let Some(refresh_token) = secrets::load_optional(&token_entry)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            auth: Auth::new(config.clone())?,
            stream_http: http_client(true)?,
            config,
            account: base_address(account),
            token_entry,
            session: Mutex::new(Session { refresh_token, id_token: None, uid: None }),
        }))
    }

    /// Returns an ID token that is valid for at least [`TOKEN_MARGIN`],
    /// renewing it when needed. A renewed refresh token is saved.
    async fn id_token(&self) -> Result<String> {
        let refresh_token = {
            let session = self.session.lock().expect("session lock");
            if let Some((token, expires)) = &session.id_token
                && *expires > Instant::now() + TOKEN_MARGIN
            {
                return Ok(token.clone());
            }
            session.refresh_token.clone()
        };
        let tokens = self.auth.refresh(&refresh_token).await?;
        if tokens.refresh_token != refresh_token {
            secrets::store_token(&self.token_entry, &tokens.refresh_token)?;
        }
        let expires = Instant::now() + Duration::from_secs(tokens.expires_in);
        let mut session = self.session.lock().expect("session lock");
        session.refresh_token = tokens.refresh_token;
        session.id_token = Some((tokens.id_token.clone(), expires));
        session.uid = Some(tokens.uid);
        Ok(tokens.id_token)
    }

    /// The signed-in user's ID, signing in first if needed.
    pub async fn uid(&self) -> Result<String> {
        if let Some(uid) = self.session.lock().expect("session lock").uid.clone() {
            return Ok(uid);
        }
        self.id_token().await?;
        Ok(self.session.lock().expect("session lock").uid.clone().expect("set by id_token"))
    }

    /// Drops the current ID token, so the next request gets a new one.
    fn forget_id_token(&self) {
        self.session.lock().expect("session lock").id_token = None;
    }

    /// Sends one database request and returns the JSON reply.
    async fn request(&self, method: Method, path: &str, query: Option<&KeyQuery>, body: Option<&Value>) -> Result<Value> {
        let token = self.id_token().await?;
        let url = match query {
            Some(query) => self.config.query_url(path, &token, query),
            None => self.config.data_url(path, &token),
        };
        self.send_request(method, url, body).await
    }

    /// The keys of the children of a database location, without their contents.
    async fn child_keys(&self, path: &str) -> Result<Vec<String>> {
        let token = self.id_token().await?;
        let found = self.send_request(Method::GET, self.config.shallow_url(path, &token), None).await?;
        Ok(found.as_object().map(|children| children.keys().cloned().collect()).unwrap_or_default())
    }

    /// Sends a request to a database URL and returns the JSON reply.
    async fn send_request(&self, method: Method, url: String, body: Option<&Value>) -> Result<Value> {
        let mut request = self.auth.http.request(method, url);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.context("could not reach the Hermes database")?;
        let status = response.status();
        let text = response.text().await.context("could not read the reply of the Hermes database")?;
        if !status.is_success() {
            if status == reqwest::StatusCode::UNAUTHORIZED {
                self.forget_id_token();
            }
            bail!("the Hermes database refused the request ({status}): {}", database_error(&text));
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Records the user's address, so others can find them.
    pub async fn register(&self) -> Result<()> {
        let key = firebase::email_key(&self.account)?;
        let uid = self.uid().await?;
        self.request(Method::PUT, &format!("emailToUid/{key}"), None, Some(&json!(uid))).await.map(drop)
    }

    /// Returns the user ID of the Hermes user with `address`, if there is one.
    pub async fn uid_for(&self, address: &str) -> Result<Option<String>> {
        let key = firebase::email_key(address)?;
        let found = self.request(Method::GET, &format!("emailToUid/{key}"), None, None).await?;
        Ok(found.as_str().map(str::to_owned))
    }

    /// Records that the user accepts messages from `other_uid`.
    pub async fn accept_contact(&self, other_uid: &str) -> Result<()> {
        let path = format!("contacts/{}/{other_uid}", self.uid().await?);
        self.request(Method::PUT, &path, None, Some(&json!(true))).await.map(drop)
    }

    /// Records every saved friend who uses Hermes on Firebase as accepted, so
    /// friends who joined later can reach the user. Returns how many were found.
    pub async fn sync_contacts(&self, friend_addresses: &[String]) -> Result<usize> {
        let mut found = 0;
        for address in friend_addresses {
            if let Some(uid) = self.uid_for(address).await? {
                self.accept_contact(&uid).await?;
                found += 1;
            }
        }
        Ok(found)
    }

    /// The stored form of `message`, sent by this user, whose ID is `uid`.
    fn envelope(&self, message: &OutgoingMessage, uid: String) -> Envelope {
        Envelope {
            from: uid,
            from_email: self.account.clone(),
            from_name: message.from_name.clone(),
            to: message.to.iter().map(|address| base_address(address)).collect(),
            group: message.group.clone(),
            body: message.body.clone(),
            sent_at: 0,
            kind: firebase::kind_name(message.kind).to_owned(),
        }
    }

    /// Delivers `message` into the inboxes of `recipient_uids` and the
    /// user's sent folder, in one update.
    pub async fn send(&self, message: &OutgoingMessage, recipient_uids: &[String]) -> Result<()> {
        let update = firebase::fan_out(&self.envelope(message, self.uid().await?), &new_push_id(), recipient_uids);
        self.request(Method::PATCH, "", None, Some(&update)).await.map(drop)
    }

    /// Deletes everything the user stored in the database: every message in
    /// their inbox and sent folder (one by one, as the rules allow), whom they
    /// accepted, and the entry that lets others find them. Messages they sent
    /// stay in their recipients' inboxes. Returns how many messages were deleted.
    pub async fn delete_data(&self) -> Result<usize> {
        let uid = self.uid().await?;
        let mut deleted = 0;
        for folder in ["inbox", "sent"] {
            for key in self.child_keys(&format!("{folder}/{uid}")).await? {
                self.request(Method::DELETE, &format!("{folder}/{uid}/{key}"), None, None).await?;
                deleted += 1;
            }
        }
        self.request(Method::DELETE, &format!("contacts/{uid}"), None, None).await?;
        let key = firebase::email_key(&self.account)?;
        self.request(Method::DELETE, &format!("emailToUid/{key}"), None, None).await?;
        Ok(deleted)
    }

    /// Deletes the Firebase account itself. Run [`Cloud::delete_data`] first:
    /// afterwards the data can no longer be reached.
    pub async fn delete_auth_account(&self) -> Result<()> {
        let token = self.id_token().await?;
        self.auth.delete_account(&token).await
    }

    /// Firebase Authentication for this client's project.
    pub fn auth(&self) -> &Auth {
        &self.auth
    }

    /// Returns up to `limit` of the newest received and sent messages, oldest first.
    pub async fn recent(&self, limit: usize) -> Result<Vec<ChatMessage>> {
        let query = KeyQuery { start_at: None, limit_to_last: Some(limit) };
        let mut entries: Vec<(String, Envelope)> = Vec::new();
        let uid = self.uid().await?;
        for folder in ["inbox", "sent"] {
            let found = self.request(Method::GET, &format!("{folder}/{uid}"), Some(&query), None).await?;
            if let Value::Object(map) = found {
                entries.extend(map.into_iter().filter_map(|(id, entry)| Some((id, serde_json::from_value(entry).ok()?))));
            }
        }
        // Push IDs sort by time across both folders.
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        let skip = entries.len().saturating_sub(limit);
        Ok(entries.into_iter().skip(skip).map(|(id, envelope)| envelope.to_chat_message(&id)).collect())
    }

    /// Reports new messages in the user's inbox to `on_event` as they
    /// arrive, reconnecting after dropped connections, until Ctrl+C.
    ///
    /// The first connection starts after the newest message already there;
    /// after a reconnect, messages that arrived meanwhile are reported.
    /// Returns an error only when the sign-in is no longer valid.
    pub async fn watch(&self, on_event: &mut dyn FnMut(WatchEvent<'_>)) -> Result<()> {
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        let mut backoff = Backoff::new();
        let mut last_seen: Option<String> = None;
        loop {
            let ended = tokio::select! {
                _ = &mut ctrl_c => return Ok(()),
                ended = self.stream_once(&mut last_seen, &mut backoff, on_event) => ended,
            };
            let error = match ended {
                // The ID token expired: reconnect at once with a new one.
                Ok(()) => continue,
                Err(error) if matches!(error.downcast_ref(), Some(AuthError::SignInAgain | AuthError::Disabled)) => {
                    return Err(error);
                }
                Err(error) => error,
            };
            let retry_in = backoff.next_delay();
            on_event(WatchEvent::Disconnected { error: format!("{error:#}"), retry_in });
            tokio::select! {
                _ = &mut ctrl_c => return Ok(()),
                _ = tokio::time::sleep(retry_in) => {}
            }
        }
    }

    /// Streams the inbox until the connection fails (an error) or the ID
    /// token is revoked (`Ok`).
    async fn stream_once(
        &self,
        last_seen: &mut Option<String>,
        backoff: &mut Backoff,
        on_event: &mut dyn FnMut(WatchEvent<'_>),
    ) -> Result<()> {
        let token = self.id_token().await?;
        let uid = self.uid().await?;
        let query = match last_seen {
            Some(id) => KeyQuery { start_at: Some(id.clone()), limit_to_last: None },
            None => KeyQuery { start_at: None, limit_to_last: Some(1) },
        };
        let url = self.config.query_url(&format!("inbox/{uid}"), &token, &query);
        let mut response = self
            .stream_http
            .get(url)
            .header(ACCEPT, "text/event-stream")
            .send()
            .await
            .context("could not open the Hermes inbox stream")?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::UNAUTHORIZED {
                self.forget_id_token();
            }
            bail!("the Hermes database refused the inbox stream ({status}): {}", database_error(&text));
        }
        backoff.reset();
        on_event(WatchEvent::Connected { folder: STREAM_NAME });

        let mut parser = SseParser::default();
        let mut pending: Vec<u8> = Vec::new();
        // On the first connection the first update is what is already there.
        let mut baseline = last_seen.is_none();
        while let Some(chunk) = response.chunk().await.context("the Hermes inbox stream failed")? {
            pending.extend_from_slice(&chunk);
            for event in parser.feed(&take_utf8(&mut pending)) {
                let change = firebase::stream_change(&event)?;
                let is_update = matches!(event.event.as_str(), "put" | "patch");
                match change {
                    StreamChange::Messages(messages) if baseline => mark_seen(&messages, last_seen),
                    StreamChange::Messages(messages) => {
                        for (id, envelope) in unseen(messages, last_seen) {
                            on_event(WatchEvent::Message(&envelope.to_chat_message(&id)));
                        }
                    }
                    StreamChange::KeepAlive | StreamChange::Ignored => {}
                    StreamChange::AuthRevoked => {
                        self.forget_id_token();
                        return Ok(());
                    }
                    StreamChange::Cancelled => bail!("Firebase stopped the inbox stream: reading it is no longer allowed"),
                }
                if is_update {
                    baseline = false;
                }
            }
        }
        bail!("Firebase closed the inbox stream")
    }
}

/// Takes the longest valid UTF-8 text from the front of `pending`, leaving
/// an incomplete character at the end for the next piece of the stream.
/// Invalid bytes are replaced rather than kept forever.
fn take_utf8(pending: &mut Vec<u8>) -> String {
    let valid = match std::str::from_utf8(pending) {
        Ok(_) => pending.len(),
        // `error_len` is `None` only when the text ends inside a character.
        Err(error) if error.error_len().is_none() => error.valid_up_to(),
        Err(_) => pending.len(),
    };
    let text = String::from_utf8_lossy(&pending[..valid]).into_owned();
    pending.drain(..valid);
    text
}

/// Records the newest of `messages` as seen, without reporting any.
fn mark_seen(messages: &[(String, Envelope)], last_seen: &mut Option<String>) {
    if let Some((newest, _)) = messages.iter().max_by(|(a, _), (b, _)| a.cmp(b))
        && last_seen.as_ref().is_none_or(|seen| newest > seen)
    {
        *last_seen = Some(newest.clone());
    }
}

/// Returns the messages newer than `last_seen`, oldest first, and records
/// the newest of them as seen. Push IDs sort by time.
fn unseen(mut messages: Vec<(String, Envelope)>, last_seen: &mut Option<String>) -> Vec<(String, Envelope)> {
    messages.retain(|(id, _)| last_seen.as_ref().is_none_or(|seen| id > seen));
    messages.sort_by(|(a, _), (b, _)| a.cmp(b));
    mark_seen(&messages, last_seen);
    messages
}

/// The `error` text of a database error reply, or the reply itself.
fn database_error(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|reply| reply["error"].as_str().map(str::to_owned))
        .unwrap_or_else(|| body.trim().chars().take(200).collect())
}

/// A new push ID from the current time and 12 random bytes.
fn new_push_id() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    // RandomState is seeded randomly by the standard library; two hashes give
    // 16 random bytes, of which 12 are used.
    let random = RandomState::new();
    let mut bytes = [0u8; 12];
    let high = random.hash_one(millis).to_le_bytes();
    let low = random.hash_one(std::process::id()).to_le_bytes();
    bytes[..8].copy_from_slice(&high);
    bytes[8..].copy_from_slice(&low[..4]);
    firebase::push_id(millis, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(body: &str) -> Envelope {
        Envelope {
            from: "u2".into(),
            from_email: "bob@example.com".into(),
            from_name: None,
            to: vec!["alice@example.com".into()],
            group: None,
            body: body.into(),
            sent_at: 0,
            kind: "chat".into(),
        }
    }

    #[test]
    fn only_messages_after_the_last_seen_are_new() {
        let mut last = Some("-Nb".to_owned());
        let new = unseen(
            vec![("-Nc".into(), envelope("c")), ("-Na".into(), envelope("a")), ("-Nb".into(), envelope("b"))],
            &mut last,
        );
        assert_eq!(new.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), vec!["-Nc"]);
        assert_eq!(last.as_deref(), Some("-Nc"));
        assert!(unseen(vec![("-Nc".into(), envelope("c"))], &mut last).is_empty(), "the same message twice");
    }

    #[test]
    fn the_first_snapshot_is_recorded_without_being_shown() {
        let mut last = None;
        mark_seen(&[("-Na".into(), envelope("a")), ("-Nd".into(), envelope("d"))], &mut last);
        assert_eq!(last.as_deref(), Some("-Nd"));
        mark_seen(&[("-Nb".into(), envelope("b"))], &mut last);
        assert_eq!(last.as_deref(), Some("-Nd"), "an older ID does not move the mark back");
        let mut empty = None;
        mark_seen(&[], &mut empty);
        assert_eq!(empty, None);
    }

    #[test]
    fn text_split_inside_a_character_waits_for_the_rest() {
        let mut pending = "ok ✓".as_bytes().to_vec();
        let last = pending.pop().unwrap();
        assert_eq!(take_utf8(&mut pending), "ok ");
        assert_eq!(pending.len(), 2, "the start of ✓ is kept");
        pending.push(last);
        assert_eq!(take_utf8(&mut pending), "✓");
        assert!(pending.is_empty());

        let mut broken = vec![b'a', 0xff, b'b'];
        assert_eq!(take_utf8(&mut broken), "a\u{fffd}b", "invalid bytes do not block the stream");
    }

    #[test]
    fn database_errors_are_read() {
        assert_eq!(database_error(r#"{"error":"Permission denied"}"#), "Permission denied");
        assert_eq!(database_error("  gateway timeout "), "gateway timeout");
    }

    /// Checks the HTTPS client against the real project without creating
    /// anything: a sign-in for an address with no account must be refused as
    /// wrong credentials, and reading the database without signing in must
    /// be refused by the rules. Run with
    /// `cargo test -- --ignored live_project`, with HERMES_FIREBASE_API_KEY
    /// and HERMES_FIREBASE_DATABASE_URL set.
    #[test]
    #[ignore = "talks to the live Firebase project"]
    fn live_project_refuses_strangers() {
        let (Ok(key), Ok(url)) =
            (std::env::var("HERMES_FIREBASE_API_KEY"), std::env::var("HERMES_FIREBASE_DATABASE_URL"))
        else {
            panic!("set HERMES_FIREBASE_API_KEY and HERMES_FIREBASE_DATABASE_URL");
        };
        let config = FirebaseConfig::new(&key, &url).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let auth = Auth::new(config.clone()).unwrap();
            let error = auth.sign_in("nobody@example.com", "not-the-password").await.unwrap_err();
            assert_eq!(error.downcast_ref::<AuthError>(), Some(&AuthError::BadCredentials), "{error:#}");

            let anonymous = http_client(false).unwrap().get(format!("{}/.json", url.trim_end_matches('/'))).send();
            let response = anonymous.await.unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED, "the database must be locked");
        });
    }

    #[test]
    fn push_ids_are_fresh() {
        let a = new_push_id();
        let b = new_push_id();
        assert_eq!(a.len(), 20);
        assert_ne!(a, b);
    }
}
