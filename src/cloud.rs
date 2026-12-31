//! Firebase over HTTPS: signing in, sending, reading and watching.
//!
//! [`Auth`] talks to Firebase Authentication (sign-up, sign-in, the
//! verification email, token refresh). [`Cloud`] is a signed-in client of the
//! Realtime Database: it keeps a fresh ID token, finds other users by
//! address, records whom the user has accepted, sends messages into
//! recipients' inboxes, collects and streams the user's own inbox.
//!
//! The database only carries messages. Each one is first saved in the
//! [`History`] on this computer and then deleted from the database, in that
//! order, so that stopping in between at worst leaves it there to be
//! collected again. What is shown always comes from the history.
//! Request URLs, bodies and replies are built and read in [`crate::firebase`].
//!
//! Chat is encrypted before it leaves this computer ([`Cloud::send_sealed`])
//! and decrypted before it is saved. The database also holds everybody's
//! public keys, at `/keys/<uid>`; which of them to trust is decided in
//! [`crate::keys`].
//!
//! Every request goes over HTTPS with the same rustls settings as the mail
//! connections ([`crate::transport::tls_client_config`]); plain HTTP is
//! refused by the client itself.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use keyring::Entry;
use reqwest::header::{ACCEPT, CONTENT_TYPE, DATE};
use reqwest::{Client, ClientBuilder, Method, StatusCode};
use serde_json::{Value, json};
use tokio_rustls::rustls::ClientConfig;

use crate::config::base_address;
use crate::firebase::{
    self, AuthCall, AuthError, Envelope, FirebaseConfig, KeyQuery, SseParser, StreamChange, Tokens,
};
use crate::history::{self, History};
use crate::keys::{self, Keys, Trust};
use crate::message::{ChatMessage, Kind, OutgoingMessage, Protection};
use crate::seal::{self, Content, Context as SealContext, Identity, PublicKeys};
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
/// Difference between two clocks that is not corrected, in milliseconds.
const CLOCK_TOLERANCE: i64 = 3000;
/// Messages collected, or deleted, with one request.
const PAGE: usize = 200;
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

    /// Ends every sign-in of the account by giving it a new password.
    ///
    /// Firebase cannot revoke one copied refresh token on request; changing
    /// the password ends all of them. The sign-in with `current` is made
    /// here, just before the change, because Firebase asks for a recent one.
    /// Returns the tokens of the new sign-in. ID tokens already handed out
    /// stay valid until they expire, at most an hour.
    pub async fn sign_out_everywhere(&self, email: &str, current: &str, new: &str) -> Result<Tokens> {
        firebase::check_new_password(new, Some(current))?;
        let tokens = self.sign_in(email, current).await?;
        let reply = self.call(AuthCall::Update, firebase::password_change_body(&tokens.id_token, new)).await?;
        firebase::parse_sign_in(&reply)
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
    /// How far this computer's clock is behind the server's, in milliseconds.
    clock_behind: i64,
}

/// A signed-in client of the Hermes Realtime Database.
pub struct Cloud {
    auth: Auth,
    stream_http: Client,
    config: FirebaseConfig,
    /// The user's address without a plus tag, in lower case.
    account: String,
    token_entry: Entry,
    // Both are locked only briefly, never across an `.await`.
    session: Mutex<Session>,
    history: Mutex<History>,
    keys: Arc<Keys>,
}

impl Cloud {
    /// Opens the client for `account` with the refresh token saved in the
    /// keyring for it. Returns `None` if no token is saved.
    pub fn open(config: FirebaseConfig, account: &str, keys: Arc<Keys>) -> Result<Option<Self>> {
        let token_entry = secrets::firebase_entry_for(account)?;
        let Some(refresh_token) = secrets::load_optional(&token_entry)? else {
            return Ok(None);
        };
        let Some(settings) = crate::config::config_path() else {
            bail!("no user configuration folder found, so there is nowhere to keep messages");
        };
        let history = History::open(&settings.with_file_name(history::HISTORY_FILE), &secrets::history_entry()?)?;
        Ok(Some(Self {
            auth: Auth::new(config.clone())?,
            stream_http: http_client(true)?,
            config,
            account: base_address(account),
            token_entry,
            session: Mutex::new(Session { refresh_token, id_token: None, uid: None, clock_behind: 0 }),
            history: Mutex::new(history),
            keys,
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
            let date = response.headers().get(DATE).and_then(|date| date.to_str().ok());
            self.session.lock().expect("session lock").clock_behind = clock_behind(date, now_millis() as i64);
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

    /// The user's own keys, with the public ones in the database, so that
    /// others can encrypt to them. Makes them the first time.
    ///
    /// An account has one key. When the database has another one than this
    /// computer, that is an error: replacing it unasked would lock out the
    /// computer it belongs to and look like an attack to every friend.
    pub async fn ready(&self) -> Result<Identity> {
        let path = format!("keys/{}", self.uid().await?);
        let published = self.request(Method::GET, &path, None, None).await;
        let published = published.context("could not read your encryption key from the Hermes database")?;
        let own = self.keys.identity()?;
        match (own, published.as_str()) {
            (Some(own), Some(text)) if own.public().to_text() == text => Ok(own),
            (_, None) => {
                let own = self.keys.ensure_identity()?;
                self.publish(&own).await?;
                Ok(own)
            }
            _ => bail!(
                "your account {} uses an encryption key that is not on this computer. Run `hermes key export` on the \
                 computer that has it and `hermes key import` here. If it is lost, `hermes key reset` makes a new one",
                self.account
            ),
        }
    }

    async fn publish(&self, identity: &Identity) -> Result<()> {
        let path = format!("keys/{}", self.uid().await?);
        let published = self.request(Method::PUT, &path, None, Some(&json!(identity.public().to_text()))).await;
        published.map(drop).context("could not publish your encryption key in the Hermes database")
    }

    /// Replaces the user's keys with new ones, here and in the database.
    pub async fn reset_keys(&self) -> Result<()> {
        let identity = Identity::generate()?;
        // Published first: if that fails, the old key still works everywhere.
        self.publish(&identity).await?;
        self.keys.save_identity(&identity)
    }

    /// Uses `identity`, brought from another computer, as the user's keys.
    pub async fn import_keys(&self, identity: &Identity) -> Result<()> {
        let path = format!("keys/{}", self.uid().await?);
        let published = self.request(Method::GET, &path, None, None).await?;
        if published.as_str().is_some_and(|text| text != identity.public().to_text()) {
            bail!("this is not the key your account {} uses now; export it again on the other computer", self.account);
        }
        self.keys.save_identity(identity)?;
        self.ready().await.map(drop)
    }

    /// The keys the user `uid` has in the database, if any.
    async fn keys_at(&self, uid: &str) -> Result<Option<PublicKeys>> {
        let found = self.request(Method::GET, &format!("keys/{uid}"), None, None).await?;
        found.as_str().map(PublicKeys::from_text).transpose()
    }

    /// The keys `address` uses now, if they use Hermes on Firebase and have any.
    pub async fn keys_for(&self, address: &str) -> Result<Option<PublicKeys>> {
        match self.uid_for(address).await? {
            Some(uid) => self.keys_at(&uid).await,
            None => Ok(None),
        }
    }

    /// Records that the user accepts messages from `other_uid`, whose address
    /// is `address`. That answers an invitation from them, so one that waits is
    /// deleted from the database with it. The history keeps it.
    pub async fn accept_contact(&self, other_uid: &str, address: &str) -> Result<()> {
        let uid = self.uid().await?;
        let mut update = firebase::deletion("inbox", &uid, &[other_uid.to_owned()]);
        update[format!("contacts/{uid}/{other_uid}")] = json!(true);
        self.request(Method::PATCH, "", None, Some(&update)).await?;
        self.history().answer_invitations(&self.account, other_uid, address)
    }

    /// The account's keys and the ones known for others.
    pub fn keys(&self) -> &Arc<Keys> {
        &self.keys
    }

    fn history(&self) -> MutexGuard<'_, History> {
        self.history.lock().expect("history lock")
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
                self.accept_contact(&uid, address).await?;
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
            protection: None,
        }
    }

    /// Refuses, with the reason, a message the rules would refuse for its
    /// length or its number of recipients; the rules only say "Permission
    /// denied". Length is counted in UTF-16 units, the larger of the usual
    /// ways to count.
    fn check_size(message: &OutgoingMessage) -> Result<()> {
        let length = message.body.encode_utf16().count();
        if length > firebase::MAX_BODY_LEN {
            bail!("the message is {length} characters long; Hermes on Firebase takes at most {}", firebase::MAX_BODY_LEN);
        }
        if message.to.len() > firebase::MAX_RECIPIENTS {
            bail!("{} recipients are too many; Hermes on Firebase takes at most {}", message.to.len(), firebase::MAX_RECIPIENTS);
        }
        Ok(())
    }

    /// Delivers `message` as readable text into the inboxes of
    /// `recipient_uids` in one update, and keeps a copy in the history. Only
    /// for invitations and their acceptance, whose text Hermes writes, and for
    /// chat the user wants to send that way.
    pub async fn send(&self, message: &OutgoingMessage, recipient_uids: &[String]) -> Result<()> {
        if message.kind == Kind::Chat && !message.plain {
            bail!("chat is not sent as readable text unless asked for");
        }
        Self::check_size(message)?;
        let uid = self.uid().await?;
        let mut envelope = self.envelope(message, uid);
        envelope.protection = message.plain.then_some(Protection::Plain);
        let id = new_push_id();
        let update = firebase::fan_out(&envelope, &id, recipient_uids);
        self.deliver(message.kind, id, envelope, &update).await
    }

    /// Encrypts `message` for each of `recipients`, given as addresses with
    /// their user IDs, and delivers it in one update. The history keeps a
    /// readable copy.
    ///
    /// When one of them has no key, or not the one known for them, nothing is
    /// sent to anybody.
    pub async fn send_sealed(&self, message: &OutgoingMessage, recipients: &[(String, String)]) -> Result<()> {
        Self::check_size(message)?;
        let own = self.ready().await?;
        let envelope = self.envelope(message, self.uid().await?);
        let id = new_push_id();
        let bound = sealed_id(&envelope.from, &id);
        let context = SealContext { id: &bound, from: &envelope.from_email, to: &envelope.to };
        let content = Content {
            sent: crate::unix_now(),
            name: envelope.from_name.clone(),
            group: envelope.group.clone(),
            body: envelope.body.clone(),
        };
        let mut sealed = Vec::new();
        for (address, uid) in recipients {
            let address = base_address(address);
            let Some(theirs) = self.keys_at(uid).await? else {
                bail!(
                    "{address} has no encryption key yet, so nothing was sent; they need to open Hermes 0.7 or later \
                     once. {}",
                    keys::PLAIN_HINT
                );
            };
            if self.keys.see(&address, &theirs, crate::unix_now())? == Trust::Changed {
                return Err(keys::changed(&address));
            }
            let body = seal::seal(&own, &theirs, &context, &content)?;
            sealed.push((uid.clone(), Envelope { body, from_name: None, group: None, ..envelope.clone() }));
        }
        let update = firebase::fan_out_each(&sealed, &id);
        let kept = Envelope { protection: Some(Protection::Sealed), ..envelope };
        self.deliver(message.kind, id, kept, &update).await
    }

    /// Writes `update` to the database and keeps `envelope` in the history.
    async fn deliver(&self, kind: Kind, id: String, mut envelope: Envelope, update: &Value) -> Result<()> {
        let started = now_millis() as i64;
        match self.request(Method::PATCH, "", None, Some(update)).await {
            // The rules give no reason, and this is the usual one.
            Err(error) if kind == Kind::Invite && error.to_string().contains("Permission denied") => {
                return Err(error.context(
                    "the invitation was not accepted; one from you is probably still waiting for their answer",
                ));
            }
            written => drop(written?),
        }
        envelope.sent_at = started + self.session.lock().expect("session lock").clock_behind;
        let uid = envelope.from.clone();
        if let Err(error) = self.history().save(&self.account, &uid, &[(id, envelope)]) {
            // Reported as an error, it would be sent again.
            eprintln!("warning: the message was sent, but your copy of it could not be saved: {error:#}");
        }
        Ok(())
    }

    /// Moves everything that waits in the database into the history: received
    /// messages, and sent copies that versions before 0.6 left there. Waiting
    /// invitations are copied and stay until they are answered, which keeps
    /// their senders from sending more. So do encrypted messages while this
    /// computer does not have the account's key, which is an error at the end.
    pub async fn collect(&self) -> Result<()> {
        let uid = self.uid().await?;
        let mut held_back = None;
        for folder in ["sent", "inbox"] {
            let mut start: Option<String> = None;
            loop {
                let query = KeyQuery { start_at: start.clone(), limit_to_first: Some(PAGE) };
                let found = self.request(Method::GET, &format!("{folder}/{uid}"), Some(&query), None).await?;
                let keys = found.as_object();
                let count = keys.map_or(0, |page| page.len());
                let last = keys.and_then(|page| page.keys().max().cloned());
                let (messages, held) = self.take_in(firebase::messages(found)).await?;
                held_back = held.or(held_back);
                self.history().save(&self.account, &uid, &messages)?;
                self.delete_saved(folder, &uid, &messages).await?;
                // What stays there, such as waiting invitations, is passed over.
                if count < PAGE || last <= start {
                    break;
                }
                start = last;
            }
        }
        held_back.map_or(Ok(()), |reason| Err(anyhow!(reason)))
    }

    /// Prepares messages from the database for the history: decrypts them and
    /// notes how they were protected. Also returns why encrypted ones were
    /// left out, if any were, because this computer lacks the account's key.
    async fn take_in(&self, messages: Vec<(String, Envelope)>) -> Result<(Vec<(String, Envelope)>, Option<String>)> {
        let (mut taken, mut held_back) = (Vec::new(), None);
        // Asked for once, after the messages were there: one sealed for an
        // earlier key of the account then cannot be meant for another computer.
        let mut own: Option<Result<Identity>> = None;
        for (id, mut envelope) in messages {
            envelope.protection = None;
            if Kind::from_header(&envelope.kind) == Kind::Chat {
                if !seal::is_sealed(&envelope.body) {
                    envelope.protection = Some(Protection::Plain);
                } else {
                    if own.is_none() {
                        own = Some(self.ready().await);
                    }
                    match own.as_ref().expect("set above") {
                        Ok(own) => envelope = self.open_sealed(own, &id, envelope).await?,
                        Err(error) => {
                            held_back = Some(format!("encrypted messages wait for you there: {error:#}"));
                            continue;
                        }
                    }
                }
            }
            taken.push((id, envelope));
        }
        Ok((taken, held_back))
    }

    /// `envelope` decrypted, or as it is and marked [`Protection::Locked`]
    /// when that is not possible with the key trusted for its sender.
    async fn open_sealed(&self, own: &Identity, id: &str, envelope: Envelope) -> Result<Envelope> {
        let trusted = || Ok::<_, anyhow::Error>(self.keys.of(&envelope.from_email)?.map(|known| known.keys));
        let mut sender = trusted()?;
        // Asked only when needed: a first message, or one with another key.
        if !sender.as_ref().is_some_and(|sender| seal::is_from(&envelope.body, sender)) {
            if let Some(now) = self.keys_at(&envelope.from).await? {
                self.keys.see(&envelope.from_email, &now, crate::unix_now())?;
            }
            sender = trusted()?;
        }
        let bound = sealed_id(&envelope.from, id);
        let context = SealContext { id: &bound, from: &envelope.from_email, to: &envelope.to };
        let content = sender.and_then(|sender| seal::open(own, &sender, &context, &envelope.body).ok());
        Ok(match content {
            Some(Content { name, group, body, .. }) => {
                Envelope { from_name: name, group, body, protection: Some(Protection::Sealed), ..envelope }
            }
            None => Envelope { protection: Some(Protection::Locked), ..envelope },
        })
    }

    /// Tries again to open the messages in the history that could not be
    /// opened, after a key was confirmed or imported. Returns those it opened.
    pub async fn reopen(&self) -> Result<Vec<ChatMessage>> {
        let locked = self.history().locked(&self.account)?;
        if locked.is_empty() {
            return Ok(Vec::new());
        }
        let own = self.ready().await?;
        let mut opened = Vec::new();
        for (number, id, envelope) in locked {
            let envelope = self.open_sealed(&own, &id, envelope).await?;
            if envelope.protection == Some(Protection::Sealed) {
                self.history().unlock(number, &envelope)?;
                opened.push(envelope.to_chat_message(&id));
            }
        }
        Ok(opened)
    }

    /// Deletes `messages`, which are in the history, from the database.
    async fn delete_saved(&self, folder: &str, uid: &str, messages: &[(String, Envelope)]) -> Result<()> {
        let delivered = messages.iter().filter(|(id, envelope)| !history::is_waiting(id, envelope));
        let ids: Vec<String> = delivered.map(|(id, _)| id.clone()).collect();
        for ids in ids.chunks(PAGE) {
            self.request(Method::PATCH, "", None, Some(&firebase::deletion(folder, uid, ids))).await?;
        }
        Ok(())
    }

    /// Deletes everything the user stored in the database: every message in
    /// their inbox and sent folder (one by one, as the rules allow), whom they
    /// accepted, their public key and the entry that lets others find them. The
    /// secret key stays in the keyring. Messages they sent
    /// stay with their recipients, and the history on this computer stays.
    /// Returns how many messages were deleted.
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
        self.request(Method::DELETE, &format!("keys/{uid}"), None, None).await?;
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

    /// Up to `limit` of the newest messages in the history, oldest first.
    /// [`Cloud::collect`] first brings it up to date.
    pub fn recent(&self, limit: usize) -> Result<Vec<ChatMessage>> {
        self.history().recent(&self.account, limit)
    }

    /// Up to `limit` of the newest invitations in the history, oldest first.
    pub fn invitations(&self, limit: usize) -> Result<Vec<ChatMessage>> {
        self.history().invitations(&self.account, limit)
    }

    /// The IDs of invitations in the history that have been answered.
    pub fn answered(&self) -> Result<Vec<String>> {
        self.history().answered(&self.account)
    }

    /// Where the history ends now, for [`Cloud::watch`].
    pub fn position(&self) -> Result<i64> {
        self.history().last_number()
    }

    /// Reports messages added to the history after `position` to `on_event`,
    /// from the user's inbox as they arrive there, reconnecting after dropped
    /// connections, until Ctrl+C.
    ///
    /// Messages that another Hermes on this computer collected are reported
    /// too. Returns an error only when the sign-in is no longer valid.
    pub async fn watch(&self, mut position: i64, on_event: &mut dyn FnMut(WatchEvent<'_>)) -> Result<()> {
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        let mut backoff = Backoff::new();
        loop {
            let ended = tokio::select! {
                _ = &mut ctrl_c => return Ok(()),
                ended = self.stream_once(&mut position, &mut backoff, on_event) => ended,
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
    /// The first update lists what waits in the inbox. Every message is saved,
    /// shown if it is new to the history, and then deleted from the database.
    async fn stream_once(
        &self,
        position: &mut i64,
        backoff: &mut Backoff,
        on_event: &mut dyn FnMut(WatchEvent<'_>),
    ) -> Result<()> {
        let token = self.id_token().await?;
        let uid = self.uid().await?;
        let mut response = self
            .stream_http
            .get(self.config.data_url(&format!("inbox/{uid}"), &token))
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
                let messages = match firebase::stream_change(&event)? {
                    StreamChange::Messages(messages) => messages,
                    StreamChange::KeepAlive | StreamChange::Ignored => Vec::new(),
                    StreamChange::AuthRevoked => {
                        self.forget_id_token();
                        return Ok(());
                    }
                    StreamChange::Cancelled => bail!("Firebase stopped the inbox stream: reading it is no longer allowed"),
                };
                let (messages, held_back) = self.take_in(messages).await?;
                if let Some(reason) = held_back {
                    on_event(WatchEvent::Notice(reason));
                }
                self.history().save(&self.account, &uid, &messages)?;
                // Also after a keep-alive: another Hermes may have added some.
                let (new, next) = self.history().received_after(&self.account, *position)?;
                *position = next;
                new.iter().for_each(|message| on_event(WatchEvent::Message(message)));
                // They are safe here. What could not be deleted now is listed,
                // and deleted, when the stream is opened again.
                let _ = self.delete_saved("inbox", &uid, &messages).await;
            }
        }
        bail!("Firebase closed the inbox stream")
    }
}

/// The ID a message is sealed with: the one it has in the database, together
/// with its sender's user ID. The history tells messages apart by both, so
/// with one of them changed an old message would count as a new one.
pub fn sealed_id(uid: &str, id: &str) -> String {
    format!("{uid}/{id}")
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

/// How far `now`, this computer's time, is behind the server's, whose reply
/// carried `date`. That has whole seconds and took a moment to arrive, so
/// small differences count as none.
fn clock_behind(date: Option<&str>, now: i64) -> i64 {
    let server = date.and_then(mail_parser::DateTime::parse_rfc822).filter(mail_parser::DateTime::is_valid);
    let behind = server.map_or(0, |server| server.to_timestamp() * 1000 - now);
    if behind.abs() > CLOCK_TOLERANCE { behind } else { 0 }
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
    use crate::seal::tests::identity;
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
            protection: None,
        }
    }

    /// The IDs the server was asked to delete, in order.
    fn deleted(server: &FakeFirebase) -> Vec<String> {
        let updates = server.database_requests().into_iter().filter(|request| request.method == "PATCH");
        updates
            .flat_map(|request| serde_json::from_str::<Value>(&request.body).unwrap().as_object().unwrap().clone())
            .filter(|(_, value)| value.is_null())
            .map(|(path, _)| path)
            .collect()
    }

    fn shown(messages: Vec<ChatMessage>) -> Vec<String> {
        messages.into_iter().map(|message| message.body).collect()
    }

    fn at(body: &str, sent_at: i64) -> Envelope {
        Envelope { sent_at, ..envelope(body) }
    }

    /// An invitation waiting under the user ID of `sender`.
    fn waiting(sender: &str) -> Envelope {
        Envelope { from: sender.into(), from_email: format!("{sender}@example.com"), kind: "invite".into(), ..at("invite", 1) }
    }

    /// Answers a read of `folder` with `entries`, and everything else with null.
    async fn holding(folder: &'static str, entries: Value) -> FakeFirebase {
        database(move |request| {
            let asked = request.method == "GET" && request.path() == format!("/{folder}/u1.json");
            Reply::ok(if asked { &entries } else { &Value::Null })
        })
        .await
    }

    #[test]
    fn a_reconnect_shows_what_was_missed_once() {
        run(async {
            let connections = AtomicUsize::new(0);
            let first = json!({ "-Na": at("while away", 1) });
            let both = json!({ "-Na": at("while away", 1), "-Nb": at("missed", 2) });
            let server = database(move |request| {
                if request.method != "GET" || request.path() != "/inbox/u1.json" {
                    return Reply::ok("null");
                }
                match connections.fetch_add(1, Ordering::SeqCst) {
                    0 => Reply::ok(put("/", first.clone())),
                    1 => Reply::ok(put("/", both.clone()) + &put("/", both.clone())),
                    _ => Reply::ok(put("/", both.clone()) + "event: auth_revoked\ndata: expired\n\n"),
                }
            })
            .await;
            let cloud = cloud(&server);
            let (mut position, mut backoff, mut seen) = (0, Backoff::new(), Vec::new());
            let mut on_event = |event: WatchEvent<'_>| {
                if let WatchEvent::Message(message) = event {
                    seen.push(message.body.clone());
                }
            };
            assert!(cloud.stream_once(&mut position, &mut backoff, &mut on_event).await.is_err(), "the stream ended");
            assert!(cloud.stream_once(&mut position, &mut backoff, &mut on_event).await.is_err());
            assert!(cloud.stream_once(&mut position, &mut backoff, &mut on_event).await.is_ok(), "reconnects at once");
            assert_eq!(seen, vec!["while away", "missed"]);
            let refreshes = || server.requests().iter().filter(|request| request.is_refresh()).count();
            assert_eq!(refreshes(), 1);
            cloud.uid_for("bob@example.com").await.unwrap();
            assert_eq!(refreshes(), 2, "the revoked token was dropped");
            assert!(deleted(&server).starts_with(&["inbox/u1/-Na".into(), "inbox/u1/-Na".into(), "inbox/u1/-Nb".into()]));
        });
    }

    #[test]
    fn collected_messages_are_kept_here_and_deleted_there() {
        run(async {
            let entries = json!({ "-Nb": at("second", 2), "-Na": at("first", 1), "zz?odd id": at("third", 3) });
            let server = holding("inbox", entries).await;
            let cloud = cloud(&server);
            cloud.collect().await.unwrap();
            assert_eq!(shown(cloud.recent(20).unwrap()), vec!["first", "second", "third"]);
            assert_eq!(deleted(&server), vec!["inbox/u1/-Na", "inbox/u1/-Nb", "inbox/u1/zz?odd id"]);
        });
    }

    #[test]
    fn a_message_that_could_not_be_saved_is_never_deleted() {
        run(async {
            let server = holding("inbox", json!({ "-Na": at("precious", 1) })).await;
            let path = std::env::temp_dir().join(format!("hermes-test-full-{}", now_millis())).join("history.db");
            let mut full = cloud(&server);
            let entry = crate::history_key::tests::empty_entry();
            full.history = Mutex::new(History::open(&path, &entry).unwrap());
            let other = rusqlite::Connection::open(&path).unwrap();
            other
                .execute_batch("CREATE TRIGGER full BEFORE INSERT ON sealed BEGIN SELECT RAISE(ABORT, 'disk full'); END;")
                .unwrap();
            let error = format!("{:#}", full.collect().await.unwrap_err());
            assert!(error.contains("disk full"), "{error}");
            let stream = database(|request| {
                Reply::ok(if request.method == "GET" { put("/-Na", json!(at("precious", 1))) } else { "null".into() })
            })
            .await;
            let streaming = Cloud { history: Mutex::new(History::open(&path, &entry).unwrap()), ..cloud(&stream) };
            let mut messages = 0;
            let mut on_event = |event: WatchEvent<'_>| messages += usize::from(matches!(event, WatchEvent::Message(_)));
            assert!(streaming.stream_once(&mut 0, &mut Backoff::new(), &mut on_event).await.is_err());
            assert_eq!(messages, 0);
            assert!(deleted(&server).is_empty() && deleted(&stream).is_empty());
            drop((full, streaming, other));
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        });
    }

    #[test]
    fn stopping_between_saving_and_deleting_loses_and_doubles_nothing() {
        run(async {
            let attempts = AtomicUsize::new(0);
            let server = database(move |request| match (request.method.as_str(), request.path()) {
                ("GET", "/inbox/u1.json") => Reply::ok(json!({ "-Na": at("hello", 1) })),
                ("PATCH", _) if attempts.fetch_add(1, Ordering::SeqCst) == 0 => Reply::Hangup,
                _ => Reply::ok("null"),
            })
            .await;
            let cloud = cloud(&server);
            assert!(cloud.collect().await.is_err());
            assert_eq!(shown(cloud.recent(20).unwrap()), vec!["hello"], "already safe");
            cloud.collect().await.unwrap();
            assert_eq!(shown(cloud.recent(20).unwrap()), vec!["hello"], "and there once");
            assert_eq!(deleted(&server), vec!["inbox/u1/-Na", "inbox/u1/-Na"], "the second time it worked");
        });
    }

    #[test]
    fn waiting_invitations_and_unreadable_entries_stay_there() {
        run(async {
            let entries = json!({
                "u7": waiting("u7"), "-Nold": waiting("u8"), "u9": at("a chat in an odd place", 2),
                "-Nbad": { "body": 7 }, "-Ntext": "text",
            });
            let server = holding("inbox", entries).await;
            let cloud = cloud(&server);
            cloud.collect().await.unwrap();
            cloud.collect().await.unwrap();
            assert_eq!(cloud.invitations(20).unwrap().len(), 2, "each is listed once");
            let mut gone = deleted(&server);
            gone.sort();
            gone.dedup();
            assert_eq!(gone, vec!["inbox/u1/-Nold", "inbox/u1/u9"]);
        });
    }

    #[test]
    fn copies_older_versions_left_in_the_sent_folder_are_moved_here() {
        run(async {
            let mine = Envelope { from: "u1".into(), from_email: "alice@example.com".into(), ..at("mine", 5) };
            let server = holding("sent", json!({ "-Na": mine })).await;
            let cloud = cloud(&server);
            cloud.collect().await.unwrap();
            assert_eq!(shown(cloud.recent(20).unwrap()), vec!["mine"]);
            assert_eq!(deleted(&server), vec!["sent/u1/-Na"]);
            assert!(cloud.history().received_after("alice@example.com", 0).unwrap().0.is_empty(), "not news to a window");
        });
    }

    #[test]
    fn a_sent_message_gets_the_servers_time_even_when_this_clock_is_wrong() {
        run(async {
            // Firebase does not say which time it stored, only what time it is.
            for (date, expected) in [
                ("Fri, 18 Dec 2026 16:34:59 GMT", Some("2026-12-18T16:34:")),
                ("Wed, 01 Jan 2070 00:00:30 GMT", Some("2070-01-01T00:00:")),
                ("yesterday", None),
                ("", None),
            ] {
                let server = database(move |_| Reply::Dated(date, "null".into())).await;
                let cloud = cloud(&server);
                cloud.send(&outgoing("hi"), &["u2".into()]).await.unwrap();
                let kept = cloud.recent(1).unwrap().remove(0).date.unwrap();
                match expected {
                    Some(expected) => assert!(kept.starts_with(expected), "{date:?}: {kept}"),
                    None => {
                        let now = mail_parser::DateTime::from_timestamp(now_millis() as i64 / 1000).to_rfc3339();
                        assert_eq!(kept[..15], now[..15], "{date:?}");
                    }
                }
            }
        });
    }

    #[test]
    fn small_clock_differences_are_left_alone() {
        let date = Some("Thu, 01 Jan 1970 00:01:00 GMT");
        assert_eq!(clock_behind(date, 60_900), 0, "whole seconds only");
        assert_eq!(clock_behind(date, 57_000), 0);
        assert_eq!(clock_behind(date, 50_000), 10_000);
        assert_eq!(clock_behind(date, 90_000), -30_000);
        for bad in [None, Some(""), Some("soon"), Some("Fri, 99 Foo 2026 99:99:99 GMT")] {
            assert_eq!(clock_behind(bad, 50_000), 0, "{bad:?}");
        }
    }

    #[test]
    fn a_sent_message_is_not_dated_after_a_slow_reply() {
        run(async {
            let arrived = std::sync::Arc::new(Mutex::new(0));
            let noted = std::sync::Arc::clone(&arrived);
            let server = database(move |_| {
                *noted.lock().unwrap() = now_millis() as i64;
                std::thread::sleep(Duration::from_millis(300));
                Reply::ok("null")
            })
            .await;
            let cloud = cloud(&server);
            cloud.send(&outgoing("hi"), &["u2".into()]).await.unwrap();
            let sent_at = cloud.history().sent_at_of_last();
            assert!(sent_at <= *arrived.lock().unwrap(), "an answer to it could otherwise sort before it");
        });
    }

    #[test]
    fn sent_messages_are_kept_once_here_and_not_there() {
        run(async {
            let server = database(|request| Reply::ok(&request.body)).await;
            let cloud = cloud(&server);
            cloud.send(&outgoing("hi"), &["u2".into(), "u3".into()]).await.unwrap();
            let mut invite = outgoing("first");
            invite.kind = Kind::Invite;
            cloud.send(&invite, &["u4".into()]).await.unwrap();
            cloud.send(&invite, &["u5".into()]).await.unwrap();
            let kept = cloud.recent(20).unwrap();
            assert_eq!(kept.len(), 3, "one for each message, also for two invitations");
            assert!(cloud.history().received_after("alice@example.com", 0).unwrap().0.is_empty());
            let writes: Vec<Value> =
                server.database_requests().iter().map(|request| serde_json::from_str(&request.body).unwrap()).collect();
            let paths: Vec<&String> = writes[0].as_object().unwrap().keys().collect();
            assert!(paths[0].starts_with("inbox/u2/-") && paths[1].starts_with("inbox/u3/-"), "{paths:?}");
            assert_eq!(writes[0].as_object().unwrap().len(), 2, "no copy for the sender there");
            assert!(writes[1].get("inbox/u4/u1").is_some(), "an invitation goes under the sender's user ID");
        });
    }

    #[test]
    fn a_refused_message_is_not_kept_as_sent() {
        run(async {
            let server = database(|_| Reply::Full(401, r#"{"error":"Permission denied"}"#.into())).await;
            let cloud = cloud(&server);
            let error = format!("{:#}", cloud.send(&outgoing("hi"), &["u2".into()]).await.unwrap_err());
            assert!(!error.contains("waiting"), "{error}");
            let mut invite = outgoing("hi");
            invite.kind = Kind::Invite;
            let error = format!("{:#}", cloud.send(&invite, &["u2".into()]).await.unwrap_err());
            assert!(error.contains("still waiting for their answer") && error.contains("Permission denied"), "{error}");
            assert!(cloud.recent(20).unwrap().is_empty());
        });
    }

    #[test]
    fn accepting_someone_clears_their_invitation_in_one_update() {
        run(async {
            let server = holding("inbox", json!({ "u7": waiting("u7"), "u8": waiting("u8") })).await;
            let cloud = cloud(&server);
            cloud.collect().await.unwrap();
            cloud.accept_contact("u7", "bob@example.com").await.unwrap();
            let last: Value = serde_json::from_str(&server.database_requests().pop().unwrap().body).unwrap();
            assert_eq!(last, json!({ "contacts/u1/u7": true, "inbox/u1/u7": null }));
            assert_eq!(cloud.invitations(20).unwrap().len(), 1, "the other one still waits");
        });
    }

    #[test]
    fn a_failed_acceptance_keeps_the_invitation() {
        run(async {
            let server = database(|request| match request.method.as_str() {
                "GET" if request.path() == "/inbox/u1.json" => Reply::ok(json!({ "u7": waiting("u7") })),
                "GET" => Reply::ok("null"),
                _ => Reply::Full(503, String::new()),
            })
            .await;
            let cloud = cloud(&server);
            cloud.collect().await.unwrap();
            assert!(cloud.accept_contact("u7", "bob@example.com").await.is_err());
            assert_eq!(cloud.invitations(20).unwrap().len(), 1);
        });
    }

    #[test]
    fn what_another_hermes_collected_is_shown_at_the_next_sign_of_life() {
        run(async {
            let server = database(|_| Reply::ok("event: put\ndata: {\"path\":\"/\",\"data\":null}\n\n")).await;
            let cloud = cloud(&server);
            cloud.history().save("alice@example.com", "u1", &[("-Na".into(), at("shown before", 1))]).unwrap();
            let position = cloud.position().unwrap();
            cloud.history().save("alice@example.com", "u1", &[("-Nb".into(), at("collected elsewhere", 2))]).unwrap();
            assert_eq!(watched_from(&cloud, position).await, vec!["collected elsewhere"]);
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
                let ended = cloud(&server).stream_once(&mut 0, &mut Backoff::new(), &mut |_| {}).await;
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
            session: Mutex::new(Session { refresh_token: "RT".into(), id_token: None, uid: None, clock_behind: 0 }),
            history: Mutex::new(History::in_memory()),
            keys: Arc::new(Keys::in_memory("alice@example.com")),
        }
    }

    /// Like [`cloud`], for `address` with the keys `number` of
    /// [`crate::seal::tests::identity`].
    pub(crate) fn cloud_of(server: &FakeFirebase, address: &str, number: u8) -> Cloud {
        let keys = Keys::in_memory(address);
        keys.save_identity(&identity(number)).unwrap();
        Cloud { account: address.into(), keys: Arc::new(keys), ..cloud(server) }
    }

    /// The keys `number` as the database has them.
    pub(crate) fn published(number: u8) -> Value {
        json!(identity(number).public().to_text())
    }

    /// A chat message to be encrypted.
    pub(crate) fn private(body: &str) -> OutgoingMessage {
        OutgoingMessage { plain: false, from_name: Some("Bruce W".into()), group: Some("team".into()), ..outgoing(body) }
    }

    /// `body` as Peter (`u2`, keys 2) seals it for Bruce (`u1`, keys 1).
    fn from_peter(id: &str, body: &str) -> Value {
        sealed_by(2, id, body, 1)
    }

    fn sealed_by(sender: u8, id: &str, body: &str, recipient: u8) -> Value {
        let to = vec!["bruce@example.com".to_owned()];
        let bound = sealed_id("u2", id);
        let context = SealContext { id: &bound, from: "peter@example.com", to: &to };
        let content = Content { sent: 5, name: Some("Peter".into()), group: None, body: body.into() };
        let body = seal::seal(&identity(sender), identity(recipient).public(), &context, &content).unwrap();
        json!({ "from": "u2", "fromEmail": "peter@example.com", "to": to, "body": body, "sentAt": 5, "kind": "chat" })
    }

    /// A database with an inbox for `u1` and the keys of `u1` and `u2`.
    async fn with_keys(inbox: Value, own: Value, peters: Value) -> FakeFirebase {
        database(move |request| match (request.method.as_str(), request.path()) {
            ("GET", "/inbox/u1.json") => Reply::ok(&inbox),
            ("GET", "/keys/u1.json") => Reply::ok(&own),
            ("GET", "/keys/u2.json") => Reply::ok(&peters),
            ("GET", "/keys/u3.json") => Reply::ok(published(3)),
            ("GET", "/emailToUid/peter@example,com.json") => Reply::ok("\"u2\""),
            _ => Reply::ok("null"),
        })
        .await
    }

    fn writes(server: &FakeFirebase) -> Vec<crate::testing::Request> {
        server.database_requests().into_iter().filter(|request| request.method != "GET").collect()
    }

    fn recipients() -> Vec<(String, String)> {
        vec![("peter+hermes@example.com".into(), "u2".into()), ("clark@example.com".into(), "u3".into())]
    }

    #[test]
    fn a_key_is_made_and_published_once() {
        run(async {
            let stored = Arc::new(Mutex::new(Value::Null));
            let kept = Arc::clone(&stored);
            let server = database(move |request| {
                assert_eq!(request.path(), "/keys/u1.json");
                if request.method == "PUT" {
                    *kept.lock().unwrap() = serde_json::from_str(&request.body).unwrap();
                }
                Reply::ok(&*kept.lock().unwrap())
            })
            .await;
            let cloud = cloud(&server);
            let made = cloud.ready().await.unwrap();
            assert_eq!(*stored.lock().unwrap(), json!(made.public().to_text()));
            assert_eq!(cloud.ready().await.unwrap().public(), made.public());
            assert_eq!(writes(&server).len(), 1);
            assert!(!server.database_requests().iter().any(|request| request.body.contains(&made.to_text()[12..40])));

            cloud.reset_keys().await.unwrap();
            let new = cloud.ready().await.unwrap();
            assert_ne!(new.public(), made.public());
            assert_eq!(*stored.lock().unwrap(), json!(new.public().to_text()));
        });
    }

    #[test]
    fn the_key_of_another_computer_is_not_replaced() {
        run(async {
            let server = with_keys(json!({ "-Na": from_peter("-Na", "for the other one") }), published(1), published(2)).await;
            let without = Cloud { account: "bruce@example.com".into(), ..cloud(&server) };
            for cloud in [&without, &cloud_of(&server, "bruce@example.com", 7)] {
                let error = cloud.ready().await.err().unwrap().to_string();
                assert!(error.contains("hermes key import") && error.contains("hermes key reset"), "{error}");
                assert!(cloud.send_sealed(&private("hi"), &recipients()).await.is_err());
                let error = cloud.collect().await.unwrap_err().to_string();
                assert!(error.contains("wait for you") && error.contains("hermes key import"), "{error}");
                assert!(cloud.recent(20).unwrap().is_empty());
            }
            assert!(writes(&server).is_empty(), "nothing is published, sent or deleted");

            assert!(without.import_keys(&identity(7)).await.unwrap_err().to_string().contains("not the key"));
            assert!(without.keys.identity().unwrap().is_none());
            without.import_keys(&identity(1)).await.unwrap();
            without.collect().await.unwrap();
            assert_eq!(shown(without.recent(20).unwrap()), vec!["for the other one"]);
        });
    }

    #[test]
    fn a_failed_reset_keeps_the_old_key() {
        run(async {
            let server = database(|request| match request.method.as_str() {
                "PUT" => Reply::Full(401, r#"{"error":"Permission denied"}"#.into()),
                _ => Reply::ok(published(1)),
            })
            .await;
            let cloud = cloud_of(&server, "bruce@example.com", 1);
            assert!(cloud.reset_keys().await.is_err());
            assert_eq!(cloud.ready().await.unwrap().public(), identity(1).public());
        });
    }

    #[test]
    fn what_is_sent_is_unreadable_there_and_readable_here() {
        run(async {
            let server = with_keys(Value::Null, published(1), published(2)).await;
            let bruce = cloud_of(&server, "bruce@example.com", 1);
            let mut message = private("meet at the harbour");
            message.to = vec!["peter+hermes@example.com".into(), "clark+hermes@example.com".into()];
            bruce.send_sealed(&message, &recipients()).await.unwrap();
            let write = writes(&server).pop().unwrap();
            for word in ["harbour", "Bruce W", "team", "protection"] {
                assert!(!write.body.contains(word), "{word}");
            }
            let update: Value = serde_json::from_str(&write.body).unwrap();
            let copies = update.as_object().unwrap();
            assert_eq!(copies.len(), 2);
            for (uid, number) in [("u2", 2), ("u3", 3)] {
                let (path, copy) = copies.iter().find(|(path, _)| path.starts_with(&format!("inbox/{uid}/"))).unwrap();
                let envelope: Envelope = serde_json::from_value(
                    { let mut copy = copy.clone(); copy["sentAt"] = json!(1); copy }).unwrap();
                assert_eq!((envelope.kind.as_str(), envelope.to.len()), ("chat", 2));
                let bound = sealed_id("u1", path.rsplit('/').next().unwrap());
                let context = SealContext { id: &bound, from: &envelope.from_email, to: &envelope.to };
                let content = seal::open(&identity(number), identity(1).public(), &context, &envelope.body).unwrap();
                assert_eq!(content.body, "meet at the harbour");
                assert_eq!((content.name.as_deref(), content.group.as_deref()), (Some("Bruce W"), Some("team")));
            }
            let kept = bruce.recent(1).unwrap().remove(0);
            assert_eq!((kept.body.as_str(), kept.protection), ("meet at the harbour", Some(Protection::Sealed)));
        });
    }

    #[test]
    fn nothing_is_sent_unless_everyone_can_be_encrypted_to() {
        run(async {
            for (peters, expected) in [
                (Value::Null, "has no encryption key yet"),
                (json!("AAAA"), "wrong length"),
                (published(9), "peter@example.com HAS CHANGED"),
            ] {
                let server = with_keys(Value::Null, published(1), peters).await;
                let bruce = cloud_of(&server, "bruce@example.com", 1);
                bruce.keys.see("peter@example.com", identity(2).public(), 1).unwrap();
                let turned: Vec<_> = recipients().into_iter().rev().collect();
                let error = bruce.send_sealed(&private("hi"), &turned).await.unwrap_err().to_string();
                assert!(error.contains(expected), "{error}");
                assert!(writes(&server).is_empty() && bruce.recent(9).unwrap().is_empty(), "{expected}");
            }
            let server = with_keys(Value::Null, published(1), published(2)).await;
            let bruce = cloud_of(&server, "bruce@example.com", 1);
            assert!(bruce.send(&private("hi"), &["u2".into()]).await.is_err(), "readable only when asked for");
            assert!(server.requests().is_empty());
        });
    }

    #[test]
    fn received_messages_are_opened_before_they_are_kept() {
        run(async {
            let mut readable = from_peter("-Nb", "");
            readable["body"] = json!("in the open");
            // What a message claims about itself does not count.
            readable["protection"] = json!("sealed");
            let mut moved = from_peter("-Nx", "moved");
            moved["sentAt"] = json!(7);
            let inbox = json!({ "-Na": from_peter("-Na", "secret"), "-Nb": readable, "-Nc": moved });
            let server = with_keys(inbox, published(1), published(2)).await;
            let bruce = cloud_of(&server, "bruce@example.com", 1);
            bruce.collect().await.unwrap();
            let kept = bruce.recent(20).unwrap();
            let seen: Vec<_> = kept.iter().map(|message| message.protection.unwrap()).collect();
            assert_eq!(seen, vec![Protection::Sealed, Protection::Plain, Protection::Locked]);
            assert_eq!((kept[0].body.as_str(), kept[0].from_name.as_deref()), ("secret", Some("Peter")));
            assert!(!kept[2].body.contains("moved"), "put under another ID");
            assert_eq!(deleted(&server).len(), 3);
            assert!(bruce.keys.of("peter@example.com").unwrap().is_some(), "his key is known from now on");
        });
    }

    /// Whoever runs the database can write anything into it.
    #[test]
    fn what_a_message_says_about_itself_does_not_count() {
        run(async {
            let claiming = |from: &str, email: &str, kind: &str, at: i64, claim: &str| {
                json!({ "from": from, "fromEmail": email, "to": ["bruce@example.com"], "body": "hi", "sentAt": at,
                    "kind": kind, "protection": claim })
            };
            let inbox = json!({
                "-Na": claiming("u1", "bruce@example.com", "chat", 1, "sealed"),
                "-Nb": claiming("u2", "peter@example.com", "chat", 2, "sealed"),
                "-Nc": claiming("u2", "peter@example.com", "accept", 3, "locked"),
            });
            let server = with_keys(inbox, published(1), published(2)).await;
            let bruce = cloud_of(&server, "bruce@example.com", 1);
            bruce.collect().await.unwrap();
            let kept: Vec<_> = bruce.recent(9).unwrap().iter().map(|message| message.protection).collect();
            assert_eq!(kept, vec![Some(Protection::Plain), Some(Protection::Plain), None]);
        });
    }

    #[test]
    fn a_message_with_a_new_key_stays_locked_until_the_key_is_confirmed() {
        run(async {
            let inbox = json!({ "-Na": sealed_by(9, "-Na", "it is me, new laptop", 1) });
            let server = with_keys(inbox, published(1), published(9)).await;
            let bruce = cloud_of(&server, "bruce@example.com", 1);
            bruce.keys.see("peter@example.com", identity(2).public(), 1).unwrap();
            bruce.collect().await.unwrap();
            let kept = bruce.recent(1).unwrap().remove(0);
            assert_eq!(kept.protection, Some(Protection::Locked));
            assert!(bruce.reopen().await.unwrap().is_empty(), "not by itself");
            bruce.keys.confirm("peter@example.com", identity(9).public()).unwrap();
            assert_eq!(shown(bruce.reopen().await.unwrap()), vec!["it is me, new laptop"]);
            assert_eq!(shown(bruce.recent(1).unwrap()), vec!["it is me, new laptop"]);
            assert!(bruce.reopen().await.unwrap().is_empty(), "once");
        });
    }

    #[test]
    fn a_message_for_an_earlier_key_is_kept_locked() {
        run(async {
            let inbox = json!({ "-Na": sealed_by(2, "-Na", "too late", 6) });
            let server = with_keys(inbox, published(1), published(2)).await;
            let bruce = cloud_of(&server, "bruce@example.com", 1);
            bruce.collect().await.unwrap();
            assert_eq!(bruce.recent(1).unwrap()[0].protection, Some(Protection::Locked));
        });
    }

    #[test]
    fn the_window_opens_messages_and_says_when_it_cannot() {
        run(async {
            let there = put("/", json!({ "-Na": from_peter("-Na", "live") }));
            let server = with_keys_and_stream(there).await;
            let bruce = cloud_of(&server, "bruce@example.com", 1);
            assert_eq!(watched(&bruce).await, vec!["live"]);
            assert!(deleted(&server).contains(&"inbox/u1/-Na".into()));

            let stranger = cloud_of(&server, "bruce@example.com", 7);
            let mut notices = Vec::new();
            let mut on_event = |event: WatchEvent<'_>| match event {
                WatchEvent::Notice(text) => notices.push(text),
                WatchEvent::Message(_) => panic!("cannot be opened here"),
                _ => {}
            };
            let before = deleted(&server).len();
            let _ = stranger.stream_once(&mut 0, &mut Backoff::new(), &mut on_event).await;
            assert!(notices[0].contains("hermes key import"), "{notices:?}");
            assert_eq!(deleted(&server).len(), before, "left for the computer that can");
        });
    }

    async fn with_keys_and_stream(stream: String) -> FakeFirebase {
        database(move |request| match (request.method.as_str(), request.path()) {
            ("GET", "/inbox/u1.json") => Reply::ok(&stream),
            ("GET", "/keys/u1.json") => Reply::ok(published(1)),
            ("GET", "/keys/u2.json") => Reply::ok(published(2)),
            _ => Reply::ok("null"),
        })
        .await
    }

    /// Answers token refreshes, and everything else with `answer`.
    pub(crate) async fn database(answer: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> FakeFirebase {
        FakeFirebase::start(move |request| {
            if request.is_refresh() { Reply::tokens(ID_TOKEN, "RT", "3600") } else { answer(request) }
        })
        .await
    }

    /// A chat message sent as readable text.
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
            key: None,
            plain: true,
        }
    }

    fn put(path: &str, data: Value) -> String {
        format!("event: put\ndata: {}\n\n", json!({ "path": path, "data": data }))
    }

    /// Watches until the stream ends and returns the texts shown.
    async fn watched(cloud: &Cloud) -> Vec<String> {
        watched_from(cloud, 0).await
    }

    async fn watched_from(cloud: &Cloud, position: i64) -> Vec<String> {
        let mut bodies = Vec::new();
        let mut on_event = |event: WatchEvent<'_>| {
            if let WatchEvent::Message(message) = event {
                bodies.push(message.body.clone());
            }
        };
        // The stream ends at once; the watch then waits five seconds to reconnect.
        let _ = tokio::time::timeout(Duration::from_secs(2), cloud.watch(position, &mut on_event)).await;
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
            let _ = tokio::time::timeout(Duration::from_secs(2), cloud.watch(0, &mut on_event)).await;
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

    /// A Firebase Authentication that signs Bruce in with `current` and takes
    /// any new password.
    async fn password_server(current: &'static str) -> FakeFirebase {
        FakeFirebase::start(move |request| {
            let body: Value = serde_json::from_str(&request.body).unwrap_or_default();
            let reply = |id: &str, refresh: &str| {
                Reply::ok(json!({ "localId": "u1", "idToken": id, "refreshToken": refresh, "expiresIn": "3600" }))
            };
            match request.path() {
                "/v1/accounts:signInWithPassword" if body["password"] == current => reply("OLD-ID", "OLD-RT"),
                "/v1/accounts:signInWithPassword" => {
                    Reply::Full(400, json!({ "error": { "message": "INVALID_LOGIN_CREDENTIALS" } }).to_string())
                }
                "/v1/accounts:update" if body["idToken"] == "OLD-ID" => reply("NEW-ID", "NEW-RT"),
                _ => Reply::Full(400, json!({ "error": { "message": "INVALID_ID_TOKEN" } }).to_string()),
            }
        })
        .await
    }

    #[test]
    fn signing_out_everywhere_sets_a_new_password_with_a_fresh_sign_in() {
        run(async {
            let server = password_server("old correct horse").await;
            let tokens = auth(&server)
                .sign_out_everywhere("bruce@example.com", "old correct horse", "new battery staple")
                .await
                .unwrap();
            assert_eq!((tokens.id_token.as_str(), tokens.refresh_token.as_str()), ("NEW-ID", "NEW-RT"));
            let requests = server.requests();
            let paths: Vec<_> = requests.iter().map(Request::path).collect();
            assert_eq!(paths, ["/v1/accounts:signInWithPassword", "/v1/accounts:update"]);
            let update: Value = serde_json::from_str(&requests[1].body).unwrap();
            assert_eq!(update, json!({ "idToken": "OLD-ID", "password": "new battery staple", "returnSecureToken": true }));
            assert!(requests.iter().all(|request| !request.target.contains("battery")), "no password in a URL");
        });
    }

    #[test]
    fn signing_out_everywhere_refuses_a_weak_or_unchanged_password_before_asking_firebase() {
        run(async {
            let server = password_server("old correct horse").await;
            for (new, expected) in [("short", "at least 12"), ("old correct horse", "differ")] {
                let error =
                    format!("{:#}", auth(&server).sign_out_everywhere("bruce@example.com", "old correct horse", new).await.unwrap_err());
                assert!(error.contains(expected), "{error}");
            }
            assert!(server.requests().is_empty());
        });
    }

    #[test]
    fn signing_out_everywhere_with_a_wrong_password_changes_nothing() {
        run(async {
            let server = password_server("old correct horse").await;
            let error = auth(&server)
                .sign_out_everywhere("bruce@example.com", "a wrong password", "new battery staple")
                .await
                .unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&AuthError::BadCredentials));
            assert_eq!(server.requests().len(), 1, "no update after a failed sign-in");
        });
    }

    #[test]
    fn a_revoked_sign_in_stops_the_watch_and_sends_nothing() {
        run(async {
            for code in ["TOKEN_EXPIRED", "INVALID_REFRESH_TOKEN", "USER_DISABLED", "USER_NOT_FOUND"] {
                let body = json!({ "error": { "code": 400, "message": code } }).to_string();
                let server = FakeFirebase::start(move |_| Reply::Full(400, body.clone())).await;
                let cloud = cloud(&server);
                let ended = tokio::time::timeout(Duration::from_secs(2), cloud.watch(0, &mut |_| {})).await;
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
            let server = database(|request| {
                if request.method != "GET" {
                    return Reply::ok("null");
                }
                let mut invite = at("invite", i64::MAX);
                invite.kind = "invite".into();
                let there = put("/", json!({ "zzzzzzzzzzzzzzzzzzzz": invite }));
                Reply::ok(there + &put("/-Na", json!(at("real", 1))))
            })
            .await;
            assert_eq!(watched(&cloud(&server)).await, vec!["invite", "real"]);
        });
    }

    #[test]
    fn a_message_from_a_slow_clock_is_shown() {
        run(async {
            let server = database(|request| {
                if request.method != "GET" {
                    return Reply::ok("null");
                }
                let there = put("/", json!({ "-Nz": at("already there", 2) }));
                Reply::ok(there + &put("/-Na", json!(at("slow clock", 3))))
            })
            .await;
            assert_eq!(watched(&cloud(&server)).await, vec!["already there", "slow clock"]);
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
