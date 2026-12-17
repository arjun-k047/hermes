//! Building and parsing Hermes chat mails.
//!
//! Every chat mail carries the `X-Hermes-Version` marker header and a fixed,
//! content-free subject. Threading uses the standard `Message-ID` and
//! `In-Reply-To` headers, following the chatmail message spec.
//!
//! A message to several people is one mail with every recipient in `To`, so
//! replies stay in a single conversation. When it was sent to a named group,
//! the `X-Hermes-Group` header carries the group name for display.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use mail_builder::MessageBuilder;
use mail_builder::headers::address::Address;
use mail_builder::headers::raw::Raw;
use mail_parser::MessageParser;

use crate::contacts;

/// Marker header present on every Hermes mail.
pub const HERMES_HEADER: &str = "X-Hermes-Version";
/// Current value of the marker header.
pub const HERMES_VERSION: &str = "1";
/// Header naming the group a message was sent to, when it was sent to one.
pub const GROUP_HEADER: &str = "X-Hermes-Group";
/// Constant subject; chat content never appears in the subject line.
pub const SUBJECT: &str = "Hermes message";

/// A chat message ready to be serialised and sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    pub from: String,
    /// The sender's nickname, sent as the display name of the From address.
    pub from_name: Option<String>,
    /// Every recipient; all of them share one mail.
    pub to: Vec<String>,
    /// Group name for the `X-Hermes-Group` header, already validated as a nickname.
    pub group: Option<String>,
    pub body: String,
    /// Message-ID without angle brackets.
    pub message_id: String,
    /// Message-ID this message replies to, without angle brackets.
    pub in_reply_to: Option<String>,
    /// Unix timestamp in seconds.
    pub date: i64,
}

/// A chat message read back from the mail server.
///
/// Text fields come from other people's mail and may contain anything; they
/// are cleaned for the terminal in [`crate::view`] before being printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub from: String,
    /// Display name of the From address, when the sender set one.
    pub from_name: Option<String>,
    /// Every address in the To header.
    pub to: Vec<String>,
    /// Group name from the `X-Hermes-Group` header, when it is a valid name.
    pub group: Option<String>,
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
    let from: Address = match &message.from_name {
        Some(name) => (name.as_str(), message.from.as_str()).into(),
        None => message.from.as_str().into(),
    };
    let to: Address = message.to.iter().map(String::as_str).collect::<Vec<_>>().into();
    let mut builder = MessageBuilder::new()
        .from(from)
        .to(to)
        .subject(SUBJECT)
        .message_id(message.message_id.as_str())
        .date(message.date)
        .header(HERMES_HEADER, Raw::new(HERMES_VERSION))
        .text_body(message.body.as_str());
    if let Some(group) = &message.group {
        builder = builder.header(GROUP_HEADER, Raw::new(group.as_str()));
    }
    if let Some(parent) = &message.in_reply_to {
        builder = builder.in_reply_to(parent.as_str());
    }
    Ok(builder.write_to_vec()?)
}

/// Parses a raw mail and returns it only if it is a Hermes chat mail.
///
/// Mail without the marker header, or with an unknown version, yields `None`
/// so that ordinary email is never shown as chat. A group header that is not
/// a valid group name is ignored.
pub fn parse(raw: &[u8]) -> Option<ChatMessage> {
    let mail = MessageParser::default().parse(raw)?;

    let marker = mail.headers().get(HERMES_HEADER)?;
    if std::str::from_utf8(marker.raw_value()).ok()?.trim() != HERMES_VERSION {
        return None;
    }

    let sender = mail.from()?.first()?;
    let from = sender.address()?.to_owned();
    let from_name = sender
        .name()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    let to = mail
        .to()
        .map(|list| list.mailboxes().filter_map(|mailbox| mailbox.address().map(str::to_owned)).collect())
        .unwrap_or_default();
    let group = mail
        .headers()
        .get(GROUP_HEADER)
        .and_then(|header| std::str::from_utf8(header.raw_value()).ok())
        .and_then(|value| contacts::validate_nickname(value).ok());
    let body = mail
        .body_text(0)
        .map(|text| text.replace("\r\n", "\n").trim_end_matches('\n').to_owned())
        .unwrap_or_default();

    Some(ChatMessage {
        from,
        from_name,
        to,
        group,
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
            from_name: None,
            to: vec!["bob+hermes@example.com".into()],
            group: None,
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
        assert_eq!(parsed.from_name, None);
        assert_eq!(parsed.to, vec!["bob+hermes@example.com".to_owned()]);
        assert_eq!(parsed.group, None);
        assert_eq!(parsed.body, "Hello Bob, testing Hermes.");
        assert_eq!(parsed.message_id.as_deref(), Some("test-1@hermes.example.com"));
        assert_eq!(parsed.in_reply_to.as_deref(), Some("earlier-0@hermes.example.com"));
        assert!(parsed.date.is_some());
    }

    #[test]
    fn display_name_round_trips() {
        let mut message = sample();
        message.from_name = Some("Alice Liddell".into());
        let parsed = parse(&build(&message).unwrap()).unwrap();
        assert_eq!(parsed.from, "alice@example.com");
        assert_eq!(parsed.from_name.as_deref(), Some("Alice Liddell"));

        message.from_name = Some("ആലീസ്".into());
        assert_eq!(parse(&build(&message).unwrap()).unwrap().from_name.as_deref(), Some("ആലീസ്"));
    }

    #[test]
    fn several_recipients_share_one_mail() {
        let mut message = sample();
        message.to = vec!["bob+hermes@example.com".into(), "carol+hermes@example.com".into()];
        message.group = Some("team".into());
        let raw = build(&message).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.contains("X-Hermes-Group: team\r\n"), "group header missing:\n{text}");
        let parsed = parse(&raw).unwrap();
        assert_eq!(parsed.to, message.to);
        assert_eq!(parsed.group.as_deref(), Some("team"));
    }

    #[test]
    fn unsafe_group_header_is_ignored() {
        let raw = b"From: a@example.com\r\nTo: b@example.com\r\nX-Hermes-Version: 1\r\nX-Hermes-Group: not a valid name!\r\nSubject: Hermes message\r\n\r\nHi\r\n";
        assert_eq!(parse(raw).unwrap().group, None);
    }

    #[test]
    fn built_mail_has_marker_and_fixed_subject() {
        let raw = String::from_utf8(build(&sample()).unwrap()).unwrap();
        assert!(raw.contains("X-Hermes-Version: 1\r\n"), "marker header missing:\n{raw}");
        assert!(raw.contains("Subject: Hermes message\r\n"), "subject missing:\n{raw}");
        assert!(!raw.contains("Subject: Hello"), "body leaked into subject");
        assert!(!raw.contains("X-Hermes-Group"), "no group header without a group");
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
