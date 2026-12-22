//! Mail transport: SMTP for sending, IMAP for reading and watching.
//!
//! The chat code talks only to the [`Transport`] trait, so a different
//! carrier (for example the Gmail API) can be added later without changes
//! elsewhere. TLS is provided by rustls with the Mozilla root store.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use futures_util::TryStreamExt;
use lettre::address::Envelope;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::config::{FALLBACK_FOLDER, HERMES_FOLDER, IMAP_HOST, IMAP_PORT, SMTP_HOST, SMTP_PORT};
use crate::keys::Keys;
use crate::message::{self, ChatMessage, OutgoingMessage};
use crate::watch::{self, Backoff, WatchEvent};
use crate::wizard::{GmailCheck, GmailFailure, GmailStep};

/// Upper bound for connecting, the TLS handshake and each SMTP command.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);

/// An authenticated IMAP session over TLS.
type ImapSession = async_imap::Session<TlsStream<TcpStream>>;

/// Operations Hermes needs from a mail carrier.
#[allow(async_fn_in_trait)]
pub trait Transport {
    /// Sends one chat message.
    async fn send(&self, message: &OutgoingMessage) -> Result<()>;
    /// Returns up to `limit` of the most recent messages matching the IMAP
    /// search `criteria` (see [`watch::chat_criteria`]), oldest first.
    async fn recent(&self, limit: usize, criteria: &str) -> Result<Vec<ChatMessage>>;
    /// Reports new messages matching `criteria()` to `on_event` as they
    /// arrive, reconnecting after dropped connections, until Ctrl+C is pressed.
    ///
    /// `criteria` is called before every search, so changes to the friends
    /// list take effect without reconnecting. Returns an error only for
    /// failures that retrying cannot fix, such as a rejected login.
    async fn watch(&self, criteria: &dyn Fn() -> String, on_event: &mut dyn FnMut(WatchEvent<'_>)) -> Result<()>;
}

/// Gmail over IMAP and SMTP, signed in with an app password.
pub struct GmailTransport {
    account: String,
    password: String,
    /// Encrypts and decrypts the mails.
    pub keys: Arc<Keys>,
}

/// Why an IMAP session could not be opened.
enum OpenError {
    /// The server refused the login; retrying with the same password cannot help.
    Rejected(anyhow::Error),
    /// Connecting, the TLS handshake or the exchange failed; worth retrying.
    Network(anyhow::Error),
}

impl From<OpenError> for anyhow::Error {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::Rejected(error) | OpenError::Network(error) => error,
        }
    }
}

impl GmailTransport {
    pub fn new(account: &str, password: String, keys: Arc<Keys>) -> Self {
        Self { account: account.to_owned(), password, keys }
    }

    /// Connects to the IMAP server over TLS and logs in.
    async fn open_session(&self) -> std::result::Result<ImapSession, OpenError> {
        let network = OpenError::Network;
        let tcp = timeout(NETWORK_TIMEOUT, TcpStream::connect((IMAP_HOST, IMAP_PORT)))
            .await
            .context("timed out connecting to the IMAP server")
            .map_err(network)?
            .context("could not connect to the IMAP server")
            .map_err(network)?;
        let server_name = ServerName::try_from(IMAP_HOST).map_err(|error| network(error.into()))?;
        let tls = timeout(NETWORK_TIMEOUT, tls_connector().map_err(network)?.connect(server_name, tcp))
            .await
            .context("timed out during the IMAP TLS handshake")
            .map_err(network)?
            .context("IMAP TLS handshake failed")
            .map_err(network)?;

        let mut client = async_imap::Client::new(tls);
        client
            .read_response()
            .await
            .context("could not read the IMAP greeting")
            .map_err(network)?
            .ok_or_else(|| network(anyhow!("the IMAP server closed the connection before its greeting")))?;
        client.login(&self.account, &self.password).await.map_err(|(error, _)| match error {
            async_imap::error::Error::No(_) | async_imap::error::Error::Bad(_) => OpenError::Rejected(
                anyhow!(error).context("IMAP login failed; check the app password and that IMAP is on in Gmail"),
            ),
            other => OpenError::Network(anyhow!(other).context("IMAP login failed")),
        })
    }

    /// Logs in to IMAP and then SMTP, as reading and sending would, and
    /// reports the first step that fails. Changes nothing in the mailbox.
    pub async fn check(&self) -> std::result::Result<GmailCheck, GmailFailure> {
        let fail = |step| move |error: anyhow::Error| GmailFailure { step, error };
        let mut session = self.open_session().await.map_err(|error| match error {
            OpenError::Rejected(error) => fail(GmailStep::ImapLogin)(error),
            OpenError::Network(error) => fail(GmailStep::ImapConnect)(error),
        })?;
        let all_mail = find_all_mail(&mut session).await.is_some();
        // The check is over either way; a failed goodbye changes nothing.
        let _ = session.logout().await;
        let mailer: AsyncSmtpTransport<Tokio1Executor> = AsyncSmtpTransport::<Tokio1Executor>::relay(SMTP_HOST)
            .map_err(|error| fail(GmailStep::SmtpConnect)(anyhow!(error)))?
            .port(SMTP_PORT)
            .credentials(Credentials::new(self.account.clone(), self.password.clone()))
            .timeout(Some(NETWORK_TIMEOUT))
            .build();
        match mailer.test_connection().await {
            Ok(true) => Ok(GmailCheck { all_mail }),
            Ok(false) => Err(fail(GmailStep::SmtpConnect)(anyhow!("the SMTP server did not answer"))),
            // A refused login is an SMTP reply; anything else never got that far.
            Err(error) if error.is_permanent() || error.is_transient() => {
                Err(fail(GmailStep::SmtpLogin)(anyhow!(error).context("SMTP login failed")))
            }
            Err(error) => Err(fail(GmailStep::SmtpConnect)(anyhow!(error).context("could not reach the SMTP server"))),
        }
    }

    /// Keeps one session in IDLE and reports new messages until the
    /// connection fails. It returns only with an error.
    async fn watch_session(
        &self,
        mut session: ImapSession,
        criteria: &dyn Fn() -> String,
        last_seen: &mut Option<u32>,
        repeats: &mut watch::Repeats,
        backoff: &mut Backoff,
        on_event: &mut dyn FnMut(WatchEvent<'_>),
    ) -> Result<Infallible> {
        let folder = open_folder(&mut session).await?;
        backoff.reset();
        on_event(WatchEvent::Connected { folder: &folder });

        // The first connection starts after the newest existing chat mail;
        // after a reconnect, messages that arrived meanwhile are caught up.
        let mut after = match *last_seen {
            Some(uid) => uid,
            None => {
                let existing = search_uids(&mut session, &criteria()).await?;
                existing.last().copied().unwrap_or(0)
            }
        };
        *last_seen = Some(after);

        loop {
            let found = search_uids(&mut session, &watch::search_query(after, &criteria())).await?;
            let uids = watch::new_uids(found, after);
            for (_, message) in fetch_messages(&mut session, &uids).await? {
                let message = self.keys.open_mail(message)?;
                if repeats.is_new(&message) {
                    on_event(WatchEvent::Message(&message));
                }
            }
            if let Some(&newest) = uids.last() {
                after = newest;
                *last_seen = Some(after);
            }

            // Status updates queued while not idling are not needed: the next
            // search covers them.
            while session.unsolicited_responses.try_recv().is_ok() {}

            let mut idle = session.idle();
            idle.init().await.context("could not start IMAP IDLE")?;
            {
                let (wait, _stop) = idle.wait_with_timeout(watch::IDLE_REFRESH);
                wait.await.context("the IMAP connection failed while idle")?;
            }
            session = idle.done().await.context("could not end IMAP IDLE")?;
        }
    }
}

/// Builds a rustls connector that trusts the bundled Mozilla root certificates.
fn tls_connector() -> Result<TlsConnector> {
    Ok(TlsConnector::from(Arc::new(tls_client_config()?)))
}

/// The rustls client settings used for every TLS connection Hermes makes:
/// IMAP here, and HTTPS to Firebase in [`crate::cloud`]. Trusts the bundled
/// Mozilla root certificates.
///
/// The *ring* provider needs only a C compiler to build, so the Windows GNU
/// target needs neither CMake nor NASM, and lettre's SMTP TLS uses the same
/// provider. rustls 0.23.48 marks it deprecated because it offers no
/// post-quantum key exchange; the aws-lc-rs provider adds that at the cost of
/// those extra build tools.
pub fn tls_client_config() -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    tls_client_config_trusting(roots)
}

/// [`tls_client_config`] with the given root certificates instead.
#[allow(deprecated)]
pub fn tls_client_config_trusting(roots: RootCertStore) -> Result<ClientConfig> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Opens, read-only, the folder Hermes reads from and returns its name.
///
/// The first choice is the folder holding all of the user's mail, which
/// Gmail names "All Mail" and marks with the RFC 6154 `\All` attribute. Chat
/// mail filed under the Hermes label and replies that arrived in the inbox
/// are both there. Accounts without such a folder (or with it hidden from
/// IMAP) fall back to the Hermes label, then the inbox.
///
/// EXAMINE opens a folder read-only, so reading never marks mail as read.
async fn open_folder(session: &mut ImapSession) -> Result<String> {
    if let Some(all_mail) = find_all_mail(session).await
        && session.examine(&all_mail).await.is_ok()
    {
        return Ok(all_mail);
    }
    if session.examine(HERMES_FOLDER).await.is_ok() {
        return Ok(HERMES_FOLDER.to_owned());
    }
    session.examine(FALLBACK_FOLDER).await.context("could not open the inbox")?;
    Ok(FALLBACK_FOLDER.to_owned())
}

/// Returns the name of the folder marked `\All`, if the server lists one.
async fn find_all_mail(session: &mut ImapSession) -> Option<String> {
    let names: Vec<async_imap::types::Name> = session.list(Some(""), Some("*")).await.ok()?.try_collect().await.ok()?;
    names
        .iter()
        .find(|name| name.attributes().iter().any(|attribute| matches!(attribute, async_imap::types::NameAttribute::All)))
        .map(|name| name.name().to_owned())
}

/// Runs a UID SEARCH and returns the matching UIDs, oldest first.
async fn search_uids(session: &mut ImapSession, query: &str) -> Result<Vec<u32>> {
    let found = session.uid_search(query).await.context("IMAP search failed")?;
    let mut uids: Vec<u32> = found.into_iter().collect();
    uids.sort_unstable();
    Ok(uids)
}

/// Fetches the given UIDs without marking them read and returns the chat
/// mails among them with their UIDs, oldest first.
async fn fetch_messages(session: &mut ImapSession, uids: &[u32]) -> Result<Vec<(u32, ChatMessage)>> {
    if uids.is_empty() {
        return Ok(Vec::new());
    }
    let uid_set = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let fetched: Vec<_> = session
        .uid_fetch(uid_set, "BODY.PEEK[]")
        .await
        .context("IMAP fetch failed")?
        .try_collect()
        .await
        .context("IMAP fetch failed")?;
    let mut messages: Vec<(u32, ChatMessage)> = fetched
        .iter()
        .filter_map(|fetch| Some((fetch.uid.unwrap_or_default(), message::parse(fetch.body()?)?)))
        .collect();
    messages.sort_by_key(|(uid, _)| *uid);
    Ok(messages)
}

impl Transport for GmailTransport {
    async fn send(&self, message: &OutgoingMessage) -> Result<()> {
        let raw = message::build(&self.keys.seal_mail(message)?)?;
        // One envelope lists every recipient, so all of them receive the same mail.
        let recipients = message
            .to
            .iter()
            .map(|address| address.parse())
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let envelope = Envelope::new(Some(message.from.parse()?), recipients)?;
        let mailer = AsyncSmtpTransport::<Tokio1Executor>::relay(SMTP_HOST)?
            .port(SMTP_PORT)
            .credentials(Credentials::new(self.account.clone(), self.password.clone()))
            .timeout(Some(NETWORK_TIMEOUT))
            .build();
        mailer
            .send_raw(&envelope, &raw)
            .await
            .context("SMTP send failed; check the app password and the recipient address")?;
        Ok(())
    }

    async fn recent(&self, limit: usize, criteria: &str) -> Result<Vec<ChatMessage>> {
        let mut session = self.open_session().await?;
        open_folder(&mut session).await?;
        let uids = search_uids(&mut session, criteria).await?;
        let wanted = &uids[uids.len().saturating_sub(limit)..];
        let messages = fetch_messages(&mut session, wanted).await?;
        // Logging out is a courtesy; a failure here does not affect the result.
        let _ = session.logout().await;
        let opened: Result<Vec<_>> = messages.into_iter().map(|(_, message)| self.keys.open_mail(message)).collect();
        opened.map(watch::without_repeats)
    }

    async fn watch(&self, criteria: &dyn Fn() -> String, on_event: &mut dyn FnMut(WatchEvent<'_>)) -> Result<()> {
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        let mut backoff = Backoff::new();
        let mut last_seen: Option<u32> = None;
        let mut repeats = watch::Repeats::default();

        loop {
            // Ctrl+C drops the session future, which closes the connection;
            // nothing is left half-written because watching is read-only.
            let error = tokio::select! {
                _ = &mut ctrl_c => return Ok(()),
                opened = self.open_session() => match opened {
                    Err(OpenError::Rejected(error)) => return Err(error),
                    Err(OpenError::Network(error)) => error,
                    Ok(session) => tokio::select! {
                        _ = &mut ctrl_c => return Ok(()),
                        ended = self.watch_session(session, criteria, &mut last_seen, &mut repeats, &mut backoff, on_event) => match ended {
                            Err(error) => error,
                        },
                    },
                },
            };
            let retry_in = backoff.next_delay();
            on_event(WatchEvent::Disconnected { error: format!("{error:#}"), retry_in });
            tokio::select! {
                _ = &mut ctrl_c => return Ok(()),
                _ = tokio::time::sleep(retry_in) => {}
            }
        }
    }
}
