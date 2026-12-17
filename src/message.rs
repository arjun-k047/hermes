//! Building and parsing Hermes chat mails.
//!
//! Every chat mail carries the `X-Hermes-Version` marker header and a fixed,
//! content-free subject. Threading uses the standard `Message-ID` and
//! `In-Reply-To` headers, following the chatmail message spec.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use mail_builder::MessageBuilder;
use mail_builder::headers::raw::Raw;
use mail_parser::MessageParser;

/// Marker header present on every Hermes mail.
pub const HERMES_HEADER: &str = "X-Hermes-Version";
/// Current value of the marker header.
pub const HERMES_VERSION: &str = "1";
/// Constant subject; chat content never appears in the subject line.
pub const SUBJECT: &str = "Hermes message";

/// A chat message ready to be serialised and sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    pub from: String,
    pub to: String,
    pub body: String,
    /// Message-ID without angle brackets.
    pub message_id: String,
    /// Message-ID this message replies to, without angle brackets.
    pub in_reply_to: Option<String>,
    /// Unix timestamp in seconds.
    pub date: i64,
}

/// A chat message read back from the mail server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub from: String,
    pub to: String,
    pub body: String,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    /// Date header rendered as RFC 3339, when present.
    pub date: Option<String>,
}

/// Creates a new, practically unique Message-ID for a mail sent by `from`.
///
/// The id combines the current time in nanoseconds, the process id and a
/// per-process counter, under a `hermes.` subdomain of the sender's domain.
pub fn new_message_id(from: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let domain = from.rsplit_once('@').map(|(_, domain)| domain).unwrap_or("localhost");
    format!(
        "{nanos:x}.{:x}.{sequence:x}@hermes.{}",
        std::process::id(),
        domain.to_ascii_lowercase()
    )
}

/// Serialises `message` as an RFC 5322 mail carrying the Hermes headers.
pub fn build(message: &OutgoingMessage) -> Result<Vec<u8>> {
    let mut builder = MessageBuilder::new()
        .from(message.from.as_str())
        .to(message.to.as_str())
        .subject(SUBJECT)
        .message_id(message.message_id.as_str())
        .date(message.date)
        .header(HERMES_HEADER, Raw::new(HERMES_VERSION))
        .text_body(message.body.as_str());
    if let Some(parent) = &message.in_reply_to {
        builder = builder.in_reply_to(parent.as_str());
    }
    Ok(builder.write_to_vec()?)
}

/// Parses a raw mail and returns it only if it is a Hermes chat mail.
///
/// Mail without the marker header, or with an unknown version, yields `None`
/// so that ordinary email is never shown as chat.
pub fn parse(raw: &[u8]) -> Option<ChatMessage> {
    let mail = MessageParser::default().parse(raw)?;

    let marker = mail.headers().get(HERMES_HEADER)?;
    if std::str::from_utf8(marker.raw_value()).ok()?.trim() != HERMES_VERSION {
        return None;
    }

    let first_address = |list: Option<mail_parser::AddressList<'_>>| -> Option<String> {
        list?.first()?.address().map(str::to_owned)
    };
    let body = mail
        .body_text(0)
        .map(|text| text.replace("\r\n", "\n").trim_end_matches('\n').to_owned())
        .unwrap_or_default();

    Some(ChatMessage {
        from: first_address(mail.from())?,
        to: first_address(mail.to()).unwrap_or_default(),
        body,
        message_id: mail.message_id().map(str::to_owned),
        in_reply_to: mail.in_reply_to().and_then(|ids| ids.first().map(str::to_owned)),
        date: mail.date().map(|date| date.to_rfc3339()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OutgoingMessage {
        OutgoingMessage {
            from: "alice@example.com".into(),
            to: "bob+hermes@example.com".into(),
            body: "Hello Bob, testing Hermes.".into(),
            message_id: "test-1@hermes.example.com".into(),
            in_reply_to: Some("earlier-0@hermes.example.com".into()),
            date: 1_797_500_000,
        }
    }

    #[test]
    fn round_trip_preserves_fields() {
        let raw = build(&sample()).expect("build");
        let parsed = parse(&raw).expect("hermes mail");
        assert_eq!(parsed.from, "alice@example.com");
        assert_eq!(parsed.to, "bob+hermes@example.com");
        assert_eq!(parsed.body, "Hello Bob, testing Hermes.");
        assert_eq!(parsed.message_id.as_deref(), Some("test-1@hermes.example.com"));
        assert_eq!(parsed.in_reply_to.as_deref(), Some("earlier-0@hermes.example.com"));
        assert!(parsed.date.is_some());
    }

    #[test]
    fn built_mail_has_marker_and_fixed_subject() {
        let raw = String::from_utf8(build(&sample()).unwrap()).unwrap();
        assert!(raw.contains("X-Hermes-Version: 1\r\n"), "marker header missing:\n{raw}");
        assert!(raw.contains("Subject: Hermes message\r\n"), "subject missing:\n{raw}");
        assert!(!raw.contains("Subject: Hello"), "body leaked into subject");
    }

    #[test]
    fn round_trip_keeps_unicode_and_multiline_text() {
        let mut message = sample();
        message.body = "Line one ✓\nLine two: നമസ്കാരം".into();
        let parsed = parse(&build(&message).unwrap()).unwrap();
        assert_eq!(parsed.body, message.body);
    }

    #[test]
    fn message_without_reply_has_no_in_reply_to() {
        let mut message = sample();
        message.in_reply_to = None;
        let parsed = parse(&build(&message).unwrap()).unwrap();
        assert_eq!(parsed.in_reply_to, None);
    }

    #[test]
    fn ordinary_mail_is_ignored() {
        let raw = b"From: someone@example.com\r\nTo: alice@example.com\r\nSubject: Hi\r\n\r\nNot a chat.\r\n";
        assert_eq!(parse(raw), None);
    }

    #[test]
    fn unknown_marker_version_is_ignored() {
        let raw = b"From: a@example.com\r\nTo: b@example.com\r\nX-Hermes-Version: 99\r\nSubject: Hermes message\r\n\r\nFuture format.\r\n";
        assert_eq!(parse(raw), None);
    }

    #[test]
    fn message_ids_are_unique_and_use_sender_domain() {
        let a = new_message_id("alice@example.com");
        let b = new_message_id("alice@example.com");
        assert_ne!(a, b);
        assert!(a.ends_with("@hermes.example.com"), "unexpected id {a}");
        assert!(!a.contains('<') && !a.contains('>'));
    }
}
