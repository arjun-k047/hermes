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

use std::collections::HashSet;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use keyring::Entry;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Client, ClientBuilder, Method, StatusCode};
use serde_json::{Value, json};
use tokio_rustls::rustls::ClientConfig;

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
/// Longest an ID token is taken to be valid, whatever the reply says.
const LONGEST_TOKEN_LIFE: Duration = Duration::from_secs(24 * 60 * 60);
/// How far apart the clocks of two people may be, in milliseconds. A message
/// ID starts with the time on its sender's clock, so it can sort before or
/// after IDs made elsewhere at the same moment.
const CLOCK_MARGIN: u64 = 24 * 60 * 60 * 1000;
/// Name shown for the Firebase inbox in the watch window.
const STREAM_NAME: &str = "your Hermes inbox";

/// Builds an HTTPS-only client. A streaming client has no overall time
/// limit, only a limit on silence between pieces of data.
///
/// Request URLs carry the ID token or the API key, so errors from this client
/// are passed through [`without_url`] before they can be shown, and the URL
/// is not sent on as a `Referer` when Firebase redirects.
fn http_client(streaming: bool) -> Result<Client> {
    Ok(client_builder(streaming, crate::transport::tls_client_config()?).build()?)
}

/// The settings of [`http_client`] for the given TLS configuration. Tests use
/// it with a configuration that trusts their own local server.
fn client_builder(streaming: bool, tls: ClientConfig) -> ClientBuilder {
    let builder = Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .referer(false)
        .connect_timeout(REQUEST_TIMEOUT);
    if streaming { builder.read_timeout(STREAM_SILENCE) } else { builder.timeout(REQUEST_TIMEOUT) }
}

/// Removes the URL, which carries the ID token or API key, from an error.
fn without_url(error: reqwest::Error) -> reqwest::Error {
    error.without_url()
}

/// The error for a failed reply of Firebase Authentication. A reply that is
/// not one of its own, such as a gateway's page, is reported by its status.
fn auth_failure(status: StatusCode, body: &str) -> anyhow::Error {
    match AuthError::from_reply(body) {
        AuthError::Other(code) if code == "UNKNOWN" => anyhow!("Firebase Authentication is not answering properly ({status})"),
        error => error.into(),
    }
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
            .map_err(without_url)
            .context("could not reach Firebase Authentication")?;
        let status = response.status();
        let text =
            response.text().await.map_err(without_url).context("could not read the reply of Firebase Authentication")?;
        if status.is_success() { Ok(text) } else { Err(auth_failure(status, &text)) }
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
            .map_err(without_url)
            .context("could not reach Firebase Authentication")?;
        let status = response.status();
        let text =
            response.text().await.map_err(without_url).context("could not read the reply of Firebase Authentication")?;
        if !status.is_success() {
            return Err(auth_failure(status, &text));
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
        let expires = Instant::now() + Duration::from_secs(tokens.expires_in).min(LONGEST_TOKEN_LIFE);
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
        let url = |token: &str| match query {
            Some(query) => self.config.query_url(path, token, query),
            None => self.config.data_url(path, token),
        };
        self.send_request(method, &url, body).await
    }

    /// The keys of the children of a database location, without their contents.
    async fn child_keys(&self, path: &str) -> Result<Vec<String>> {
        let found = self.send_request(Method::GET, &|token| self.config.shallow_url(path, token), None).await?;
        Ok(found.as_object().map(|children| children.keys().cloned().collect()).unwrap_or_default())
    }

    /// Sends a request to the database URL that `url` builds from an ID token
    /// and returns the JSON reply.
    ///
    /// The token can expire before its time here is up, for example while the
    /// computer sleeps. A request refused for that reason changed nothing, so
    /// it is repeated once with a new token. Firebase answers 401 to a request
    /// the rules refuse too; repeating that would not help.
    async fn send_request(&self, method: Method, url: &dyn Fn(&str) -> String, body: Option<&Value>) -> Result<Value> {
        let mut repeated = false;
        loop {
            let token = self.id_token().await?;
            let mut request = self.auth.http.request(method.clone(), url(&token));
            if let Some(body) = body {
                request = request.json(body);
            }
            let response = request.send().await.map_err(without_url).context("could not reach the Hermes database")?;
            let status = response.status();
            let text =
                response.text().await.map_err(without_url).context("could not read the reply of the Hermes database")?;
            if status.is_success() {
                return serde_json::from_str(&text).context("the Hermes database sent a reply that is not JSON");
            }
            let reason = database_error(&text);
            if status == StatusCode::UNAUTHORIZED {
                self.forget_id_token();
                if !repeated && !reason.eq_ignore_ascii_case("Permission denied") {
                    repeated = true;
                    continue;
                }
            }
            bail!("the Hermes database refused the request ({status}): {reason}");
        }
    }

    /// Records the user's address, so others can find them.
    pub async fn register(&self) -> Result<()> {
        let key = firebase::email_key(&self.account)?;
        // The rules change the address to lower case, which turns some other
        // letters into ASCII ones, so they take only plain ASCII addresses.
        if !self.account.is_ascii() {
            bail!("{} has letters outside A to Z, which Hermes on Firebase does not take in an address", self.account);
        }
        let uid = self.uid().await?;
        self.request(Method::PUT, &format!("emailToUid/{key}"), None, Some(&json!(uid))).await.map(drop)
    }

    /// Returns the user ID of the Hermes user with `address`, if there is one.
    pub async fn uid_for(&self, address: &str) -> Result<Option<String>> {
        let key = firebase::email_key(address)?;
        let found = self.request(Method::GET, &format!("emailToUid/{key}"), None, None).await?;
        Ok(found.as_str().filter(|uid| firebase::is_uid(uid)).map(str::to_owned))
    }

    /// Records that the user accepts messages from `other_uid`.
    pub async fn accept_contact(&self, other_uid: &str) -> Result<()> {
        let path = format!("contacts/{}/{other_uid}", self.uid().await?);
        self.request(Method::PUT, &path, None, Some(&json!(true))).await.map(drop)
    }

    /// Withdraws [`Cloud::accept_contact`] for `address`, so the rules stop
    /// letting their messages in. Returns whether they use Hermes on Firebase.
    pub async fn revoke_contact(&self, address: &str) -> Result<bool> {
        let Some(other_uid) = self.uid_for(address).await? else { return Ok(false) };
        let path = format!("contacts/{}/{other_uid}", self.uid().await?);
        self.request(Method::DELETE, &path, None, None).await?;
        Ok(true)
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
            from_name: message.from_name.as_deref().map(|name| shorten(name, firebase::MAX_FROM_NAME_LEN)),
            to: message.to.iter().map(|address| base_address(address)).collect(),
            group: message.group.clone(),
            body: message.body.clone(),
            sent_at: 0,
            kind: firebase::kind_name(message.kind).to_owned(),
        }
    }

    /// Delivers `message` into the inboxes of `recipient_uids` and the
    /// user's sent folder, in one update.
    ///
    /// A message the rules would refuse for its length or its number of
    /// recipients is refused here, with the reason; the rules only say
    /// "Permission denied". Length is counted
    /// in UTF-16 units, the larger of the usual ways to count.
    pub async fn send(&self, message: &OutgoingMessage, recipient_uids: &[String]) -> Result<()> {
        let length = message.body.encode_utf16().count();
        if length > firebase::MAX_BODY_LEN {
            bail!("the message is {length} characters long; Hermes on Firebase takes at most {}", firebase::MAX_BODY_LEN);
        }
        if message.to.len() > firebase::MAX_RECIPIENTS {
            bail!("{} recipients are too many; Hermes on Firebase takes at most {}", message.to.len(), firebase::MAX_RECIPIENTS);
        }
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
    ///
    /// IDs that claim to be from later than tomorrow are left out: the sender
    /// picks the ID, and such ones would take the places of the newest messages.
    pub async fn recent(&self, limit: usize) -> Result<Vec<ChatMessage>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let end = firebase::push_id(now_millis() + CLOCK_MARGIN, [63; 12]);
        let query = KeyQuery { start_at: None, end_at: Some(end), limit_to_last: Some(limit) };
        let mut entries: Vec<(String, Envelope)> = Vec::new();
        let uid = self.uid().await?;
        for folder in ["inbox", "sent"] {
            let found = self.request(Method::GET, &format!("{folder}/{uid}"), Some(&query), None).await?;
            if let Value::Object(map) = found {
                entries.extend(map.into_iter().filter_map(|(id, entry)| Some((id, serde_json::from_value(entry).ok()?))));
            }
        }
        // The server sets the time, so it orders both folders better than IDs.
        entries.sort_by(|(a, first), (b, second)| (first.sent_at, a).cmp(&(second.sent_at, b)));
        let skip = entries.len().saturating_sub(limit);
        Ok(entries.into_iter().skip(skip).map(|(id, envelope)| envelope.to_chat_message(&id)).collect())
    }

    /// Reports new messages in the user's inbox to `on_event` as they
    /// arrive, reconnecting after dropped connections, until Ctrl+C.
    ///
    /// What is already there on the first connection is not reported; after a
    /// reconnect, messages that arrived meanwhile are.
    /// Returns an error only when the sign-in is no longer valid.
    pub async fn watch(&self, on_event: &mut dyn FnMut(WatchEvent<'_>)) -> Result<()> {
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        let mut backoff = Backoff::new();
        let mut seen = Seen::new(now_millis());
        loop {
            let ended = tokio::select! {
                _ = &mut ctrl_c => return Ok(()),
                ended = self.stream_once(&mut seen, &mut backoff, on_event) => ended,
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
    ///
    /// Reads every message whose ID is at most a day older than the last sign
    /// of life of the stream, and tells new ones by their ID being new, not by
    /// its order: the ID is the sender's choice, and their clock may be slow.
    async fn stream_once(
        &self,
        seen: &mut Seen,
        backoff: &mut Backoff,
        on_event: &mut dyn FnMut(WatchEvent<'_>),
    ) -> Result<()> {
        let token = self.id_token().await?;
        let uid = self.uid().await?;
        let query = KeyQuery { start_at: Some(seen.start()), ..KeyQuery::default() };
        let url = self.config.query_url(&format!("inbox/{uid}"), &token, &query);
        let mut response = self
            .stream_http
            .get(url)
            .header(ACCEPT, "text/event-stream")
            .send()
            .await
            .map_err(without_url)
            .context("could not open the Hermes inbox stream")?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            if status == StatusCode::UNAUTHORIZED {
                self.forget_id_token();
            }
            bail!("the Hermes database refused the inbox stream ({status}): {}", database_error(&text));
        }
        backoff.reset();
        on_event(WatchEvent::Connected { folder: STREAM_NAME });

        let mut parser = SseParser::default();
        let mut pending: Vec<u8> = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(without_url).context("the Hermes inbox stream failed")? {
            pending.extend_from_slice(&chunk);
            for event in parser.feed(&take_utf8(&mut pending)) {
                let change = firebase::stream_change(&event)?;
                let is_update = matches!(event.event.as_str(), "put" | "patch");
                seen.last_alive = now_millis();
                match change {
                    StreamChange::Messages(messages) => {
                        for (id, envelope) in seen.new_ones(messages) {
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
                    seen.started = true;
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

/// What the watch has already seen of the inbox, kept across reconnects.
struct Seen {
    ids: HashSet<String>,
    /// Whether the first update, which lists what is already there, has come.
    started: bool,
    /// When the stream last sent anything, in milliseconds since 1970.
    last_alive: u64,
}

impl Seen {
    fn new(now: u64) -> Self {
        Self { ids: HashSet::new(), started: false, last_alive: now }
    }

    /// The first message ID to ask for when connecting.
    fn start(&self) -> String {
        firebase::push_id(self.last_alive.saturating_sub(CLOCK_MARGIN), [0; 12])
    }

    /// Records `messages` as seen and returns those to report, oldest first:
    /// the ones not seen before, or none while the first update is read.
    fn new_ones(&mut self, mut messages: Vec<(String, Envelope)>) -> Vec<(String, Envelope)> {
        messages.retain(|(id, _)| self.ids.insert(id.clone()) && self.started);
        messages.sort_by(|(a, _), (b, _)| a.cmp(b));
        messages
    }
}

/// The start of `text` that fits in `limit` UTF-16 units, the way the rules
/// count. A nickname may have 40 characters, and an emoji is two units.
fn shorten(text: &str, limit: usize) -> String {
    let mut units = 0;
    let fits = |c: &char| {
        units += c.len_utf16();
        units <= limit
    };
    text.chars().take_while(fits).collect::<String>().trim_end().to_owned()
}

/// The `error` text of a database error reply, or the reply itself.
fn database_error(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|reply| reply["error"].as_str().map(str::to_owned))
        .unwrap_or_else(|| body.trim().chars().take(200).collect())
}

/// Milliseconds since 1970, or 0 if the clock is before that.
fn now_millis() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_millis() as u64).unwrap_or(0)
}

/// A new push ID from the current time and 12 random bytes.
fn new_push_id() -> String {
    let millis = now_millis();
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
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::testing::{DATABASE_HOST, FakeFirebase, Reply, Request};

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

    fn ids(messages: &[(String, Envelope)]) -> Vec<&str> {
        messages.iter().map(|(id, _)| id.as_str()).collect()
    }

    #[test]
    fn only_messages_not_seen_before_are_new() {
        let mut seen = Seen::new(0);
        let there = vec![("-Nb".into(), envelope("b")), ("-Nd".into(), envelope("d"))];
        assert!(seen.new_ones(there.clone()).is_empty(), "the first update is what was already there");
        seen.started = true;
        let mut more = there;
        more.extend([("-Ne".into(), envelope("e")), ("-Nc".into(), envelope("c"))]);
        assert_eq!(ids(&seen.new_ones(more.clone())), vec!["-Nc", "-Ne"], "in any order, shown oldest first");
        assert!(seen.new_ones(more).is_empty(), "the same messages twice");
    }

    #[test]
    fn a_reconnect_shows_what_was_missed_once() {
        run(async {
            let connections = AtomicUsize::new(0);
            let first = json!({ id_at(-3): envelope("before") });
            let mut both = first.clone();
            both[id_at(-2)] = json!(envelope("missed"));
            let server = database(move |_| {
                let (first, later) = (first.clone(), both.clone());
                match connections.fetch_add(1, Ordering::SeqCst) {
                    0 => Reply::ok(put("/", first)),
                    1 => Reply::ok(put("/", later.clone()) + &put("/", later)),
                    _ => Reply::ok(put("/", later) + "event: auth_revoked\ndata: expired\n\n"),
                }
            })
            .await;
            let cloud = cloud(&server);
            let (mut seen, mut backoff, mut shown) = (Seen::new(now_millis()), Backoff::new(), Vec::new());
            let mut on_event = |event: WatchEvent<'_>| {
                if let WatchEvent::Message(message) = event {
                    shown.push(message.body.clone());
                }
            };
            assert!(cloud.stream_once(&mut seen, &mut backoff, &mut on_event).await.is_err(), "the stream ended");
            assert!(cloud.stream_once(&mut seen, &mut backoff, &mut on_event).await.is_err());
            assert!(cloud.stream_once(&mut seen, &mut backoff, &mut on_event).await.is_ok(), "reconnects at once");
            assert_eq!(shown, vec!["missed"]);
            assert_eq!(server.requests().iter().filter(|request| request.is_refresh()).count(), 1);
            cloud.uid_for("bob@example.com").await.unwrap_err();
            assert_eq!(server.requests().iter().filter(|request| request.is_refresh()).count(), 2, "the token was dropped");
        });
    }

    #[test]
    fn a_stream_that_is_cancelled_or_damaged_is_an_error() {
        run(async {
            for (stream, expected) in [
                ("event: cancel\ndata: null\n\n", "no longer allowed"),
                ("event: put\ndata: {\"path\":\n\n", "EOF while parsing"),
                ("", "closed"),
            ] {
                let server = database(move |_| Reply::ok(stream)).await;
                let ended = cloud(&server).stream_once(&mut Seen::new(0), &mut Backoff::new(), &mut |_| {}).await;
                let error = format!("{:#}", ended.unwrap_err());
                assert!(error.contains(expected), "{error}");
            }
        });
    }

    #[test]
    fn removing_a_friend_withdraws_their_access() {
        run(async {
            let server = database(|request| Reply::ok(if request.method == "GET" { "\"u2\"" } else { "null" })).await;
            assert!(cloud(&server).revoke_contact("Bob+hermes@example.com").await.unwrap());
            let last = server.database_requests().pop().unwrap();
            assert_eq!((last.method.as_str(), last.path()), ("DELETE", "/contacts/u1/u2.json"));

            let nobody = database(|_| Reply::ok("null")).await;
            assert!(!cloud(&nobody).revoke_contact("bob@example.com").await.unwrap());
            assert_eq!(nobody.database_requests().len(), 1, "nothing to delete");
        });
    }

    #[test]
    fn far_future_ids_do_not_crowd_out_recent_messages() {
        run(async {
            let server = database(|_| Reply::ok("null")).await;
            cloud(&server).recent(20).await.unwrap();
            for request in server.database_requests() {
                let end = request.target.split("endAt=%22").nth(1).expect("an upper bound").split("%22").next().unwrap();
                assert!(id_at(0).as_str() < end && end < id_at(3 * 24 * 60).as_str(), "{end}");
                assert!(end < "zzzzzzzzzzzzzzzzzzzz", "{end}");
            }
        });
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

    const ID_TOKEN: &str = "SECRET-ID-TOKEN";

    /// Runs an async test on its own runtime.
    pub(crate) fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(test);
    }

    fn test_config() -> FirebaseConfig {
        FirebaseConfig::new("SECRET-API-KEY", &format!("https://{DATABASE_HOST}")).unwrap()
    }

    fn client(server: &FakeFirebase, streaming: bool) -> Client {
        let tls = crate::transport::tls_client_config_trusting(server.roots.clone()).unwrap();
        server.route(client_builder(streaming, tls)).build().unwrap()
    }

    fn auth(server: &FakeFirebase) -> Auth {
        Auth { http: client(server, false), config: test_config() }
    }

    /// A client of `server`, signed in as alice (`u1`) with the refresh token `RT`.
    pub(crate) fn cloud(server: &FakeFirebase) -> Cloud {
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        Cloud {
            auth: auth(server),
            stream_http: client(server, true),
            config: test_config(),
            account: "alice@example.com".into(),
            token_entry: secrets::firebase_entry_for("alice@example.com").unwrap(),
            session: Mutex::new(Session { refresh_token: "RT".into(), id_token: None, uid: None }),
        }
    }

    /// Answers token refreshes, and everything else with `answer`.
    pub(crate) async fn database(answer: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> FakeFirebase {
        FakeFirebase::start(move |request| {
            if request.is_refresh() { Reply::tokens(ID_TOKEN, "RT", "3600") } else { answer(request) }
        })
        .await
    }

    pub(crate) fn outgoing(body: &str) -> OutgoingMessage {
        OutgoingMessage {
            from: "alice@example.com".into(),
            from_name: None,
            to: vec!["bob+hermes@example.com".into()],
            group: None,
            body: body.into(),
            message_id: "x@hermes.example.com".into(),
            in_reply_to: None,
            date: 0,
            kind: crate::message::Kind::Chat,
        }
    }

    /// A push ID made `minutes` from now.
    fn id_at(minutes: i64) -> String {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        firebase::push_id((now + minutes * 60_000) as u64, [7; 12])
    }

    fn put(path: &str, data: Value) -> String {
        format!("event: put\ndata: {}\n\n", json!({ "path": path, "data": data }))
    }

    /// Watches until the stream ends and returns the texts shown.
    async fn watched(cloud: &Cloud) -> Vec<String> {
        let mut bodies = Vec::new();
        let mut on_event = |event: WatchEvent<'_>| {
            if let WatchEvent::Message(message) = event {
                bodies.push(message.body.clone());
            }
        };
        // The stream ends at once; the watch then waits five seconds to reconnect.
        let _ = tokio::time::timeout(Duration::from_secs(2), cloud.watch(&mut on_event)).await;
        bodies
    }

    #[test]
    fn network_errors_do_not_show_tokens_or_keys() {
        run(async {
            let server = database(|_| Reply::Hangup).await;
            let cloud = cloud(&server);
            let mut errors = vec![cloud.uid_for("bob@example.com").await.unwrap_err()];
            let mut shown = Vec::new();
            let mut on_event = |event: WatchEvent<'_>| {
                if let WatchEvent::Disconnected { error, .. } = event {
                    shown.push(error);
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(2), cloud.watch(&mut on_event)).await;
            let hangup = FakeFirebase::start(|_| Reply::Hangup).await;
            errors.push(auth(&hangup).sign_in("alice@example.com", "pw").await.unwrap_err());
            errors.push(auth(&hangup).refresh("SECRET-REFRESH").await.unwrap_err());
            shown.extend(errors.iter().map(|error| format!("{error:#}")));
            assert_eq!(shown.len(), 4);
            for text in shown {
                assert!(!text.contains("SECRET"), "{text}");
            }
        });
    }

    #[test]
    fn an_untrusted_certificate_and_plain_http_are_refused() {
        run(async {
            let server = database(|_| Reply::ok("\"u2\"")).await;
            let usual_roots = crate::transport::tls_client_config().unwrap();
            let http = server.route(client_builder(false, usual_roots)).build().unwrap();
            assert!(Auth { http, config: test_config() }.sign_in("alice@example.com", "pw").await.is_err());
            assert!(client(&server, false).get(format!("http://{DATABASE_HOST}/")).send().await.is_err(), "plain HTTP");
            assert!(server.requests().is_empty(), "nothing was sent");
        });
    }

    #[test]
    fn an_expired_token_is_renewed_and_the_request_repeated_once() {
        run(async {
            let refreshes = AtomicUsize::new(0);
            let server = FakeFirebase::start(move |request| {
                if request.is_refresh() {
                    let count = refreshes.fetch_add(1, Ordering::SeqCst);
                    Reply::tokens(&format!("T{count}"), "RT", "3600")
                } else if request.target.contains("auth=T0") {
                    // What Firebase answers after a laptop has slept.
                    Reply::Full(401, r#"{"error":"Auth token is expired"}"#.into())
                } else {
                    Reply::ok("\"u2\"")
                }
            })
            .await;
            assert_eq!(cloud(&server).uid_for("bob@example.com").await.unwrap().as_deref(), Some("u2"));
            assert_eq!(server.database_requests().len(), 2);
        });
    }

    #[test]
    fn a_token_refused_twice_is_an_error_and_not_a_loop() {
        run(async {
            let server = database(|_| Reply::Full(401, r#"{"error":"Auth token is expired"}"#.into())).await;
            let error = cloud(&server).uid_for("bob@example.com").await.unwrap_err().to_string();
            assert!(error.contains("expired"), "{error}");
            assert_eq!(server.database_requests().len(), 2);
        });
    }

    #[test]
    fn a_refusal_by_the_rules_is_not_repeated() {
        run(async {
            let server = database(|_| Reply::Full(401, r#"{"error":"Permission denied"}"#.into())).await;
            let error = cloud(&server).send(&outgoing("hi"), &["u2".into()]).await.unwrap_err().to_string();
            assert!(error.contains("Permission denied"), "{error}");
            assert_eq!(server.database_requests().len(), 1);
        });
    }

    #[test]
    fn failed_and_damaged_replies_are_errors() {
        run(async {
            for (status, body, expected) in [
                (500, "<html>oops</html>", "500"),
                (503, "", "503"),
                (404, r#"{"error":"404 Not Found"}"#, "404"),
                (429, r#"{"error":{"nested":1}}"#, "429"),
                (200, "<html>sign in to the hotel Wi-Fi</html>", "not JSON"),
                (200, "", "not JSON"),
            ] {
                let server = database(move |_| Reply::Full(status, body.into())).await;
                let error = format!("{:#}", cloud(&server).uid_for("bob@example.com").await.unwrap_err());
                assert!(error.contains(expected), "{error}");
            }
            let server = database(|_| Reply::CutOff("\"u2\"".into())).await;
            let error = format!("{:#}", cloud(&server).uid_for("bob@example.com").await.unwrap_err());
            assert!(error.contains("could not read the reply") && !error.contains("SECRET"), "{error}");
        });
    }

    #[test]
    fn sign_in_failures_are_told_apart() {
        run(async {
            for (status, body, expected) in [
                (400, r#"{"error":{"message":"INVALID_LOGIN_CREDENTIALS"}}"#, "wrong address or Hermes password"),
                (400, r#"{"error":{"message":"TOO_MANY_ATTEMPTS_TRY_LATER : blocked"}}"#, "too many attempts"),
                (503, "<html>unavailable</html>", "503"),
            ] {
                let server = FakeFirebase::start(move |_| Reply::Full(status, body.into())).await;
                let error = format!("{:#}", auth(&server).sign_in("alice@example.com", "my-password").await.unwrap_err());
                assert!(error.contains(expected), "{error}");
                assert!(!error.contains("my-password"), "{error}");
            }
            let server = FakeFirebase::start(|_| Reply::ok("{}")).await;
            assert!(auth(&server).sign_up("alice@example.com", "pw").await.is_err(), "success without tokens");
        });
    }

    #[test]
    fn a_revoked_sign_in_stops_the_watch_and_sends_nothing() {
        run(async {
            for code in ["TOKEN_EXPIRED", "INVALID_REFRESH_TOKEN", "USER_DISABLED", "USER_NOT_FOUND"] {
                let body = json!({ "error": { "code": 400, "message": code } }).to_string();
                let server = FakeFirebase::start(move |_| Reply::Full(400, body.clone())).await;
                let cloud = cloud(&server);
                let ended = tokio::time::timeout(Duration::from_secs(2), cloud.watch(&mut |_| {})).await;
                assert!(ended.expect("stops instead of retrying").is_err(), "{code}");
                assert!(cloud.send(&outgoing("hi"), &["u2".into()]).await.is_err());
                assert!(server.database_requests().is_empty(), "{code}");
            }
        });
    }

    #[test]
    fn one_token_serves_many_requests_until_it_is_about_to_expire() {
        run(async {
            for (expires_in, refreshes) in [("3600", 1), ("60", 3), ("18446744073709551615", 1)] {
                let server = FakeFirebase::start(move |request| {
                    if request.is_refresh() { Reply::tokens(ID_TOKEN, "RT", expires_in) } else { Reply::ok("null") }
                })
                .await;
                let cloud = cloud(&server);
                for _ in 0..3 {
                    assert_eq!(cloud.uid_for("bob@example.com").await.unwrap(), None);
                }
                let seen = server.requests().iter().filter(|request| request.is_refresh()).count();
                assert_eq!(seen, refreshes, "a token for {expires_in} s");
            }
        });
    }

    #[test]
    fn a_changed_refresh_token_is_saved_and_used_next() {
        run(async {
            let server = FakeFirebase::start(|request| {
                if request.is_refresh() { Reply::tokens(ID_TOKEN, "RT2", "60") } else { Reply::ok("null") }
            })
            .await;
            let cloud = cloud(&server);
            cloud.uid_for("bob@example.com").await.unwrap();
            assert_eq!(secrets::load_optional(&cloud.token_entry).unwrap().as_deref(), Some("RT2"));
            cloud.uid_for("bob@example.com").await.unwrap();
            let used: Vec<String> =
                server.requests().into_iter().filter(Request::is_refresh).map(|request| request.body).collect();
            assert!(used[0].ends_with("=RT") && used[1].ends_with("=RT2"), "{used:?}");
        });
    }

    #[test]
    fn a_stranger_cannot_silence_the_window_with_a_message_id() {
        // Invitations are open to everyone, and the sender picks the ID. One
        // that sorts after every real ID must not hide what comes later.
        run(async {
            let server = database(|_| {
                let mut invite = envelope("invite");
                invite.kind = "invite".into();
                let there = put("/", json!({ "zzzzzzzzzzzzzzzzzzzz": invite }));
                Reply::ok(there + &put(&format!("/{}", id_at(0)), json!(envelope("real"))))
            })
            .await;
            assert_eq!(watched(&cloud(&server)).await, vec!["real"]);
            let query = &server.database_requests()[0].target;
            assert!(!query.contains("limitToLast"), "with a limit, that ID pushes real ones out: {query}");
        });
    }

    #[test]
    fn a_message_from_a_slow_clock_is_shown() {
        run(async {
            let server = database(|_| {
                let there = put("/", json!({ id_at(0): envelope("already there") }));
                Reply::ok(there + &put(&format!("/{}", id_at(-10)), json!(envelope("ten minutes slow"))))
            })
            .await;
            assert_eq!(watched(&cloud(&server)).await, vec!["ten minutes slow"]);
        });
    }

    #[test]
    fn recent_messages_survive_bad_entries_and_empty_folders() {
        run(async {
            let server = database(|request| {
                if request.path().starts_with("/sent/") {
                    return Reply::ok("null");
                }
                Reply::ok(json!({ "-Na": { "body": 7 }, "-Nb": envelope("good"), "-Nc": null, "-Nd": "text" }))
            })
            .await;
            let cloud = cloud(&server);
            let bodies: Vec<String> = cloud.recent(20).await.unwrap().into_iter().map(|message| message.body).collect();
            assert_eq!(bodies, vec!["good"]);
            let before = server.database_requests().len();
            assert!(cloud.recent(0).await.unwrap().is_empty());
            assert_eq!(server.database_requests().len(), before, "Firebase refuses a limit of 0, so it is not asked");
        });
    }

    #[test]
    fn deleting_an_account_works_with_hostile_message_ids() {
        run(async {
            let server = database(|request| {
                if request.method == "GET" && request.path() == "/inbox/u1.json" {
                    return Reply::ok(json!({ "a?b=c&d": true, "x y%2e": true, "-Nreal": true }));
                }
                if request.path().ends_with(".json") { Reply::ok("null") } else { Reply::Full(404, String::new()) }
            })
            .await;
            assert_eq!(cloud(&server).delete_data().await.unwrap(), 3);
            let requests = server.database_requests();
            let deleted: Vec<&str> =
                requests.iter().filter(|request| request.method == "DELETE").map(Request::path).collect();
            for path in ["/inbox/u1/a%3Fb%3Dc%26d.json", "/inbox/u1/x%20y%252e.json", "/inbox/u1/-Nreal.json"] {
                assert!(deleted.contains(&path), "{path} in {deleted:?}");
            }
        });
    }

    #[test]
    fn a_message_too_long_for_the_database_is_refused_before_sending() {
        run(async {
            let server = database(|_| Reply::ok("null")).await;
            let cloud = cloud(&server);
            cloud.send(&outgoing(&"x".repeat(4000)), &["u2".into()]).await.unwrap();
            let before = server.requests().len();
            for body in ["x".repeat(4001), "😀".repeat(2001)] {
                let Err(error) = cloud.send(&outgoing(&body), &["u2".into()]).await else { panic!("should be refused") };
                assert!(error.to_string().contains("4000"), "{error}");
            }
            assert_eq!(server.requests().len(), before, "nothing was sent");
        });
    }

    #[test]
    fn too_many_recipients_are_refused_before_sending() {
        run(async {
            let server = database(|_| Reply::ok("null")).await;
            let cloud = cloud(&server);
            let mut message = outgoing("hi");
            message.to = (0..50).map(|at| format!("friend{at}+hermes@example.com")).collect();
            cloud.send(&message, &["u2".into()]).await.unwrap();
            let before = server.requests().len();
            message.to.push("bob@example.com".into());
            let error = cloud.send(&message, &["u2".into()]).await.unwrap_err().to_string();
            assert!(error.contains("51") && error.contains("at most 50"), "{error}");
            assert_eq!(server.requests().len(), before, "nothing was sent");
        });
    }

    #[test]
    fn names_are_shortened_to_what_the_rules_count() {
        assert_eq!(shorten("Alice", 40), "Alice");
        assert_eq!(shorten(&"n".repeat(40), 40).len(), 40);
        assert_eq!(shorten(&"\u{1f600}".repeat(40), 40), "\u{1f600}".repeat(20));
        assert_eq!(shorten("abc\u{1f600}", 4), "abc", "never half a character");
        assert_eq!(shorten("ab cd", 3), "ab", "no space left at the end");
    }

    #[test]
    fn an_address_the_rules_refuse_is_not_registered() {
        run(async {
            let server = database(|_| Reply::ok("null")).await;
            for account in ["ren\u{e9}@example.com", "\u{212a}im@example.com"] {
                let cloud = Cloud { account: account.into(), ..cloud(&server) };
                let error = cloud.register().await.unwrap_err().to_string();
                assert!(error.contains("outside A to Z"), "{error}");
            }
            assert!(server.requests().is_empty(), "nothing was sent");
        });
    }

    #[test]
    fn an_answer_that_is_not_a_user_id_finds_nobody() {
        run(async {
            for answer in ["null", "7", "true", "{\"a\":\"u2\"}", "[]", "\"\"", "\"u2/../u3\""] {
                let server = database(move |_| Reply::ok(answer)).await;
                assert_eq!(cloud(&server).uid_for("bob@example.com").await.unwrap(), None, "{answer}");
            }
        });
    }
}
