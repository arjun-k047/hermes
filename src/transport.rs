//! Mail transport: SMTP for sending, IMAP for reading.
//!
//! The chat code talks only to the [`Transport`] trait, so a different
//! carrier (for example the Gmail API) can be added later without changes
//! elsewhere. TLS is provided by rustls with the Mozilla root store.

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
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::config::{FALLBACK_FOLDER, HERMES_FOLDER, IMAP_HOST, IMAP_PORT, SMTP_HOST, SMTP_PORT};
use crate::message::{self, ChatMessage, HERMES_HEADER, HERMES_VERSION, OutgoingMessage};

/// Upper bound for connecting, the TLS handshake and each SMTP command.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);

/// Operations Hermes needs from a mail carrier.
#[allow(async_fn_in_trait)]
pub trait Transport {
    /// Sends one chat message.
    async fn send(&self, message: &OutgoingMessage) -> Result<()>;
    /// Returns up to `limit` of the most recent chat messages, oldest first.
    async fn recent(&self, limit: usize) -> Result<Vec<ChatMessage>>;
}

/// Gmail over IMAP and SMTP, signed in with an app password.
pub struct GmailTransport {
    account: String,
    password: String,
}

impl GmailTransport {
    pub fn new(account: &str, password: String) -> Self {
        Self { account: account.to_owned(), password }
    }
}

/// Builds a rustls connector that trusts the bundled Mozilla root certificates.
///
/// The *ring* provider needs only a C compiler to build, so the Windows GNU
/// target needs neither CMake nor NASM, and lettre's SMTP TLS uses the same
/// provider. rustls 0.23.48 marks it deprecated because it offers no
/// post-quantum key exchange; the aws-lc-rs provider adds that at the cost of
/// those extra build tools.
#[allow(deprecated)]
fn tls_connector() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

impl Transport for GmailTransport {
    async fn send(&self, message: &OutgoingMessage) -> Result<()> {
        let raw = message::build(message)?;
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

    async fn recent(&self, limit: usize) -> Result<Vec<ChatMessage>> {
        let tcp = timeout(NETWORK_TIMEOUT, TcpStream::connect((IMAP_HOST, IMAP_PORT)))
            .await
            .context("timed out connecting to the IMAP server")?
            .context("could not connect to the IMAP server")?;
        let server_name = ServerName::try_from(IMAP_HOST)?;
        let tls = timeout(NETWORK_TIMEOUT, tls_connector()?.connect(server_name, tcp))
            .await
            .context("timed out during the IMAP TLS handshake")?
            .context("IMAP TLS handshake failed")?;

        let mut client = async_imap::Client::new(tls);
        client
            .read_response()
            .await?
            .ok_or_else(|| anyhow!("the IMAP server closed the connection before its greeting"))?;
        let mut session = client
            .login(&self.account, &self.password)
            .await
            .map_err(|(error, _)| error)
            .context("IMAP login failed; check the app password and that IMAP is on in Gmail")?;

        // EXAMINE opens the folder read-only, so listing never marks mail as read.
        if session.examine(HERMES_FOLDER).await.is_err() {
            session.examine(FALLBACK_FOLDER).await.context("could not open the inbox")?;
        }

        let found = session
            .uid_search(format!("HEADER {HERMES_HEADER} {HERMES_VERSION}"))
            .await
            .context("IMAP search failed")?;
        let mut uids: Vec<u32> = found.into_iter().collect();
        uids.sort_unstable();
        let wanted = &uids[uids.len().saturating_sub(limit)..];

        let mut messages = Vec::with_capacity(wanted.len());
        if !wanted.is_empty() {
            let uid_set = wanted.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
            let fetched: Vec<_> = session
                .uid_fetch(uid_set, "BODY.PEEK[]")
                .await
                .context("IMAP fetch failed")?
                .try_collect()
                .await
                .context("IMAP fetch failed")?;
            for fetch in &fetched {
                if let Some(parsed) = fetch.body().and_then(message::parse) {
                    messages.push((fetch.uid.unwrap_or_default(), parsed));
                }
            }
        }
        // Logging out is a courtesy; a failure here does not affect the result.
        let _ = session.logout().await;

        messages.sort_by_key(|(uid, _)| *uid);
        Ok(messages.into_iter().map(|(_, message)| message).collect())
    }
}
