//! Building and parsing Hermes chat mails.
//!
//! Every chat mail carries the `X-Hermes-Version` marker header and a fixed,
//! content-free subject. Threading uses the standard `Message-ID` and
//! `In-Reply-To` headers, following the chatmail message spec.
//!
//! A message to several people is one mail with every recipient in `To`, so
//! replies stay in a single conversation. When it was sent to a named group,
//! the `X-Hermes-Group` header carries the group name for display.
//!
//! Every chat mail sets `Reply-To` to the sender's `+hermes` address, so a
//! reply written in an ordinary mail app comes back to the address Hermes
//! reads. Such replies carry no marker header; [`parse`] still accepts them,
//! marks them with `hermes: false`, and keeps only their new text (see
//! [`strip_quoted_reply`]). Callers decide which of them to show.
//!
//! Invitations and their acceptance are Hermes mails too, marked with the
//! `X-Hermes-Kind` header (see [`Kind`]); an ordinary chat message has no
//! such header, so mail from earlier versions reads as chat.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use mail_builder::MessageBuilder;
use mail_builder::headers::address::Address;
use mail_builder::headers::raw::Raw;
use mail_parser::{HeaderName, MessageParser};
use serde::{Deserialize, Serialize};

use crate::{config, contacts};

/// Marker header present on every Hermes mail.
pub const HERMES_HEADER: &str = "X-Hermes-Version";
/// Current value of the marker header.
pub const HERMES_VERSION: &str = "1";
/// Header naming the group a message was sent to, when it was sent to one.
pub const GROUP_HEADER: &str = "X-Hermes-Group";
/// Constant subject; chat content never appears in the subject line.
pub const SUBJECT: &str = "Hermes message";
/// Header marking an invitation or an accepted invitation.
pub const KIND_HEADER: &str = "X-Hermes-Kind";

/// Header carrying the sender's encryption key (see [`crate::keys`]).
pub const KEY_HEADER: &str = "X-Hermes-Key";
/// Characters of the key on each line of its header.
const KEY_LINE: usize = 70;

/// Whether a message was encrypted on its way here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protection {
    /// It was, and it could be opened.
    Sealed,
    /// It was readable on the way.
    Plain,
    /// It was, and it could not be opened; the text is still the sealed one.
    Locked,
}

/// What a Hermes mail is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Kind {
    /// An ordinary chat message. Sent without a kind header.
    #[default]
    Chat,
    /// A request to chat, sent by `hermes add` (`X-Hermes-Kind: invite`).
    Invite,
    /// The reply to an invitation, sent by `hermes accept` (`X-Hermes-Kind: accept`).
    Accept,
}

impl Kind {
    /// The kind header's value, or `None` for chat, which is sent without one.
    pub fn header_value(self) -> Option<&'static str> {
        match self {
            Kind::Chat => None,
            Kind::Invite => Some("invite"),
            Kind::Accept => Some("accept"),
        }
    }

    /// Reads a kind header's value. Values this version does not know are
    /// read as chat, so a newer sender's message is still shown.
    pub fn from_header(value: &str) -> Kind {
        match value.trim().to_ascii_lowercase().as_str() {
            "invite" => Kind::Invite,
            "accept" => Kind::Accept,
            _ => Kind::Chat,
        }
    }
}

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
    pub kind: Kind,
    /// The sender's encryption key, for mail (see [`crate::keys`]).
    pub key: Option<String>,
    /// Send chat as readable text, because the user asked for it.
    pub plain: bool,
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
    /// `true` for mail sent by Hermes (it carries the marker header); `false`
    /// for an ordinary mail, such as a reply written in a mail app.
    pub hermes: bool,
    /// Always [`Kind::Chat`] for ordinary mail.
    pub kind: Kind,
    /// The encryption key a mail carries, as sent.
    pub key: Option<String>,
    /// `None` for messages from versions before 0.7, and where it does not
    /// matter, as for an invitation.
    pub protection: Option<Protection>,
    /// `true` for a mail whose sender Gmail did not confirm (see
    /// [`gmail_confirmed_sender`]). Always `false` for Firebase, which knows
    /// its senders by their sign-in.
    pub sender_unverified: bool,
}

/// Header in which a receiving mail server records its checks of the sender.
pub const AUTH_RESULTS_HEADER: &str = "Authentication-Results";
/// Name Gmail's servers give themselves in [`AUTH_RESULTS_HEADER`].
const GMAIL_AUTHSERV: &str = "mx.google.com";

/// Reports whether Gmail confirmed that a mail comes from the domain of
/// `from`, judging by the `Authentication-Results` headers in `values`, in
/// the order they appear in the mail.
///
/// Only the topmost header naming Gmail counts: servers add theirs above
/// what is already there, so headers further down came with the mail and
/// can be written by anyone. The sender is confirmed by a DMARC pass for
/// the domain of `from`, or, where Gmail reports no DMARC pass, by a DKIM
/// pass signed by that domain or one of its subdomains or parents. An SPF
/// pass alone does not count: it checks the envelope sender, which is not
/// the address shown.
pub fn gmail_confirmed_sender<'a>(values: impl IntoIterator<Item = &'a str>, from: &str) -> bool {
    let Some(domain) = from.rsplit_once('@').map(|(_, domain)| domain.trim().to_ascii_lowercase()) else {
        return false;
    };
    let Some(results) = values.into_iter().map(without_comments).find(|value| {
        value.split(';').next().is_some_and(|server| server.trim().eq_ignore_ascii_case(GMAIL_AUTHSERV))
    }) else {
        return false;
    };
    let checks: Vec<Vec<&str>> =
        results.split(';').skip(1).map(|check| check.split_whitespace().collect()).collect();
    let property = |check: &[&str], name: &str| {
        check.iter().find_map(|part| {
            let (key, value) = part.split_once('=')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim_start_matches('@').to_ascii_lowercase())
        })
    };
    let passed = |check: &[&str], method: &str| {
        check.first().is_some_and(|result| result.eq_ignore_ascii_case(&format!("{method}=pass")))
    };
    let dmarc = checks
        .iter()
        .any(|check| passed(check, "dmarc") && property(check, "header.from").is_none_or(|from| from == domain));
    let aligned = |signer: &str| {
        signer == domain || domain.ends_with(&format!(".{signer}")) || signer.ends_with(&format!(".{domain}"))
    };
    let dkim = checks.iter().any(|check| {
        passed(check, "dkim")
            && property(check, "header.d")
                .or_else(|| property(check, "header.i").map(|i| i.rsplit('@').next().unwrap_or_default().to_owned()))
                .is_some_and(|signer| aligned(&signer))
    });
    dmarc || dkim
}

/// Drops the `( … )` comments of a header value, nested ones included, and
/// unfolds its lines.
fn without_comments(value: &str) -> String {
    let mut depth = 0usize;
    let mut kept = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            '\r' | '\n' => kept.push(' '),
            _ => kept.push(c),
        }
    }
    kept
}

/// Returns the new text of a reply written in a mail app, without the quoted
/// earlier messages.
///
/// Lines starting with `>` are dropped, and everything from an attribution
/// line (`On … wrote:`, which mail apps may wrap over two lines) or an
/// `-----Original Message-----` separator onwards is cut. If nothing is left,
/// the original text is kept so a message is never shown empty. Attribution
/// lines in other languages are not recognised.
pub fn strip_quoted_reply(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut kept: Vec<&str> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let wrote = |candidate: &str| candidate.trim_end().ends_with("wrote:");
        let attribution = trimmed.starts_with("On ")
            && (wrote(trimmed) || lines.get(index + 1).is_some_and(|next| wrote(next)));
        if attribution || trimmed == "-----Original Message-----" {
            break;
        }
        if !trimmed.starts_with('>') {
            kept.push(line);
        }
    }
    let new_text = kept.join("\n").trim().to_owned();
    if new_text.is_empty() { text.trim().to_owned() } else { new_text }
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
    // Replies written in a mail app go to Reply-To, so they arrive at the
    // sender's +hermes address rather than the plain one.
    let reply_address = config::plus_address(&message.from)?;
    let reply_to: Address = match &message.from_name {
        Some(name) => (name.clone(), reply_address).into(),
        None => reply_address.into(),
    };
    let mut builder = MessageBuilder::new()
        .from(from)
        .reply_to(reply_to)
        .to(to)
        .subject(SUBJECT)
        .message_id(message.message_id.as_str())
        .date(message.date)
        .header(HERMES_HEADER, Raw::new(HERMES_VERSION))
        .text_body(message.body.as_str());
    if let Some(group) = &message.group {
        builder = builder.header(GROUP_HEADER, Raw::new(group.as_str()));
    }
    if let Some(kind) = message.kind.header_value() {
        builder = builder.header(KIND_HEADER, Raw::new(kind));
    }
    if let Some(key) = &message.key {
        // Mail limits the length of a line; a header goes on in indented ones.
        let lines: Vec<&str> = key.as_bytes().chunks(KEY_LINE).filter_map(|line| std::str::from_utf8(line).ok()).collect();
        builder = builder.header(KEY_HEADER, Raw::new(lines.join("\r\n ")));
    }
    if let Some(parent) = &message.in_reply_to {
        builder = builder.in_reply_to(parent.as_str());
    }
    Ok(builder.write_to_vec()?)
}

/// Parses a raw mail into a chat message.
///
/// Mail with the current marker header is Hermes mail (`hermes: true`). Mail
/// without it, such as a reply written in a mail app, is returned with
/// `hermes: false` and only its new text; whether to show it is decided by
/// the caller (see [`crate::watch`]). Mail with a marker of an unknown
/// version yields `None`, and a group header that is not a valid group name
/// is ignored. So does mail naming more than one sender: mail servers may
/// have checked a different one than the one shown.
pub fn parse(raw: &[u8]) -> Option<ChatMessage> {
    let mail = MessageParser::default().parse(raw)?;

    let hermes = match mail.headers().get(HERMES_HEADER) {
        Some(marker) if std::str::from_utf8(marker.raw_value()).ok()?.trim() == HERMES_VERSION => true,
        Some(_) => return None,
        None => false,
    };

    let from_headers = mail.headers().iter().filter(|header| matches!(header.name(), HeaderName::From)).count();
    if from_headers != 1 || mail.from()?.mailboxes().count() != 1 {
        return None;
    }
    let sender = mail.from()?.mailboxes().next()?;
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
    let text = mail
        .body_text(0)
        .map(|text| text.replace("\r\n", "\n").trim_end_matches('\n').to_owned())
        .unwrap_or_default();
    let body = if hermes { text } else { strip_quoted_reply(&text) };
    let kind = match mail.headers().get(KIND_HEADER) {
        Some(header) if hermes => Kind::from_header(std::str::from_utf8(header.raw_value()).ok()?),
        _ => Kind::Chat,
    };

    let key = mail
        .headers()
        .get(KEY_HEADER)
        .and_then(|header| std::str::from_utf8(header.raw_value()).ok())
        .map(|value| value.split_whitespace().collect());
    let results = mail
        .headers()
        .iter()
        .filter(|header| header.name().as_str().eq_ignore_ascii_case(AUTH_RESULTS_HEADER))
        .filter_map(|header| std::str::from_utf8(header.raw_value()).ok());
    let sender_unverified = !gmail_confirmed_sender(results, &from);

    Some(ChatMessage {
        key,
        protection: None,
        sender_unverified,
        from,
        from_name,
        to,
        group,
        body,
        message_id: mail.message_id().map(str::to_owned),
        in_reply_to: mail.in_reply_to().and_then(|ids| ids.first().map(str::to_owned)),
        date: mail.date().map(|date| date.to_rfc3339()),
        hermes,
        kind,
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
            kind: Kind::Chat,
            key: None,
            plain: false,
        }
    }

    #[test]
    fn invitations_and_acceptances_round_trip() {
        for kind in [Kind::Invite, Kind::Accept] {
            let mut message = sample();
            message.kind = kind;
            let parsed = parse(&build(&message).unwrap()).unwrap();
            assert!(parsed.hermes);
            assert_eq!(parsed.kind, kind);
        }
        let raw = String::from_utf8(build(&OutgoingMessage { kind: Kind::Invite, ..sample() }).unwrap()).unwrap();
        assert!(raw.contains("X-Hermes-Kind: invite\r\n"), "kind header missing:\n{raw}");
    }

    #[test]
    fn chat_messages_carry_no_kind_header() {
        let raw = String::from_utf8(build(&sample()).unwrap()).unwrap();
        assert!(!raw.contains("X-Hermes-Kind"), "chat needs no kind header:\n{raw}");
        assert_eq!(parse(raw.as_bytes()).unwrap().kind, Kind::Chat);
    }

    #[test]
    fn kind_header_values() {
        assert_eq!(Kind::Chat.header_value(), None);
        assert_eq!(Kind::Invite.header_value(), Some("invite"));
        assert_eq!(Kind::Accept.header_value(), Some("accept"));
        assert_eq!(Kind::from_header(" Invite "), Kind::Invite);
        assert_eq!(Kind::from_header("accept"), Kind::Accept);
        assert_eq!(Kind::from_header("reaction"), Kind::Chat, "unknown kinds read as chat");
    }

    #[test]
    fn kind_header_on_ordinary_mail_is_ignored() {
        let raw = b"From: a@example.com\r\nTo: b@example.com\r\nX-Hermes-Kind: invite\r\nSubject: Hi\r\n\r\nHi\r\n";
        assert_eq!(parse(raw).unwrap().kind, Kind::Chat, "only Hermes mail can be an invitation");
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
    fn hermes_mail_is_marked_as_hermes() {
        assert!(parse(&build(&sample()).unwrap()).unwrap().hermes);
    }

    #[test]
    fn reply_to_is_the_senders_plus_address() {
        let raw = String::from_utf8(build(&sample()).unwrap()).unwrap();
        let reply_to = raw.lines().find(|line| line.starts_with("Reply-To:")).expect("Reply-To header");
        assert!(reply_to.contains("alice+hermes@example.com"), "unexpected {reply_to}");

        let mut named = sample();
        named.from_name = Some("Alice".into());
        named.from = "alice+hermes@example.com".into();
        let raw = String::from_utf8(build(&named).unwrap()).unwrap();
        let reply_to = raw.lines().find(|line| line.starts_with("Reply-To:")).expect("Reply-To header");
        assert!(reply_to.contains("Alice") && reply_to.contains("<alice+hermes@example.com>"), "unexpected {reply_to}");
        assert!(!reply_to.contains("+hermes+hermes"), "an existing plus tag is kept as is");
    }

    #[test]
    fn ordinary_mail_is_parsed_as_plain() {
        let raw = b"From: someone@example.com\r\nTo: alice@example.com\r\nSubject: Hi\r\n\r\nNot a chat.\r\n";
        let parsed = parse(raw).expect("ordinary mail");
        assert!(!parsed.hermes);
        assert_eq!(parsed.from, "someone@example.com");
        assert_eq!(parsed.body, "Not a chat.");
    }

    #[test]
    fn plain_reply_keeps_only_the_new_text() {
        let raw = concat!(
            "From: Bob <bob@example.com>\r\n",
            "To: alice+hermes@example.com\r\n",
            "Subject: Re: Hermes message\r\n",
            "In-Reply-To: <test-1@hermes.example.com>\r\n",
            "Date: Wed, 17 Dec 2026 14:05:00 +0530\r\n",
            "\r\n",
            "Sure, 8 works.\r\n",
            "\r\n",
            "On Wed, 17 Dec 2026 at 14:01, Alice <alice+hermes@example.com> wrote:\r\n",
            "> movie tonight?\r\n",
        );
        let parsed = parse(raw.as_bytes()).expect("plain reply");
        assert!(!parsed.hermes);
        assert_eq!(parsed.from_name.as_deref(), Some("Bob"));
        assert_eq!(parsed.body, "Sure, 8 works.");
        assert_eq!(parsed.in_reply_to.as_deref(), Some("test-1@hermes.example.com"));
    }

    #[test]
    fn quoted_history_is_removed() {
        assert_eq!(
            strip_quoted_reply("Yes!\n\nOn Wed, 17 Dec 2026 at 14:01, Alice Liddell <\nalice+hermes@example.com> wrote:\n\n> hi\n"),
            "Yes!",
            "attribution wrapped over two lines"
        );
        assert_eq!(strip_quoted_reply("> question?\nanswer\n> another?\nsecond answer"), "answer\nsecond answer");
        assert_eq!(strip_quoted_reply("ok\n\n-----Original Message-----\nFrom: Alice\nhi"), "ok");
        assert_eq!(strip_quoted_reply("line one\n\nline three"), "line one\n\nline three", "nothing quoted");
        assert_eq!(strip_quoted_reply("> only a quote"), "> only a quote", "never empty");
        assert_eq!(
            strip_quoted_reply("On the way, see you soon"),
            "On the way, see you soon",
            "a line starting with On is not an attribution"
        );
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

    #[test]
    fn damaged_mail_never_panics() {
        let mut message = sample();
        message.from_name = Some("ആലീസ്".into());
        message.group = Some("team".into());
        let raw = build(&message).unwrap();
        for end in 0..raw.len() {
            let _ = parse(&raw[..end]);
        }
        // Every byte replaced in turn by ones that mean something in mail.
        for at in 0..raw.len() {
            for byte in [0, b'\n', b':', b'<', b'"', b'=', 0xff] {
                let mut damaged = raw.clone();
                damaged[at] = byte;
                let _ = parse(&damaged);
            }
        }
    }

    #[test]
    fn mail_without_a_sender_address_is_skipped() {
        for from in ["", "From: \r\n", "From: <>\r\n"] {
            let raw = format!("{from}To: alice@example.com\r\nX-Hermes-Version: 1\r\n\r\nhi\r\n");
            assert_eq!(parse(raw.as_bytes()), None, "{from:?}");
        }
    }

    #[test]
    fn mail_naming_several_senders_is_refused() {
        // Servers may check one of the addresses while a reader shows another,
        // which is how such mail passes for a friend's.
        for from in [
            "From: bob@example.com, mallory@example.net\r\n",
            "From: bob@example.com\r\nFrom: mallory@example.net\r\n",
            "From: mallory@example.net\r\nfrom: bob@example.com\r\n",
        ] {
            let raw = format!("{from}To: alice@example.com\r\nX-Hermes-Version: 1\r\n\r\nhi\r\n");
            assert_eq!(parse(raw.as_bytes()), None, "{from:?}");
        }
    }

    #[test]
    fn the_address_counts_even_when_the_name_is_another_address() {
        let raw = b"From: \"bob@example.com\" <mallory@example.net>\r\nTo: alice@example.com\r\nX-Hermes-Version: 1\r\n\r\nhi\r\n";
        assert_eq!(parse(raw).unwrap().from, "mallory@example.net");
    }

    #[test]
    fn message_text_cannot_become_a_header() {
        let mut message = sample();
        message.body = "\r\nX-Hermes-Kind: invite\r\nX-Hermes-Group: team\r\n\r\n.\r\nstill here".into();
        let parsed = parse(&build(&message).unwrap()).unwrap();
        assert_eq!((parsed.kind, parsed.group), (Kind::Chat, None));
        assert!(parsed.body.contains("X-Hermes-Kind: invite") && parsed.body.ends_with("still here"), "{:?}", parsed.body);
    }

    #[test]
    fn a_very_long_message_survives_mail() {
        let mut message = sample();
        message.body = "0123456789 ✓ ".repeat(80_000).trim_end().to_owned();
        assert_eq!(parse(&build(&message).unwrap()).unwrap().body, message.body);
    }

    /// A mail from Peter with the given `Authentication-Results` lines on
    /// top, in the order a mailbox shows them.
    fn checked_mail(results: &[&str]) -> ChatMessage {
        let mut raw = String::new();
        for result in results {
            raw.push_str(&format!("Authentication-Results: {result}\r\n"));
        }
        raw.push_str("From: Peter <peter@example.com>\r\nTo: bruce@example.com\r\nSubject: Hi\r\n\r\nhello\r\n");
        parse(raw.as_bytes()).expect("a readable mail")
    }

    const GMAIL_PASS: &str = "mx.google.com;\r\n       dkim=pass header.i=@example.com header.s=s1 header.b=abc;\r\n       \
                              spf=pass (google.com: domain of peter@example.com designates 192.0.2.1 as permitted \
                              sender) smtp.mailfrom=peter@example.com;\r\n       dmarc=pass (p=REJECT sp=REJECT \
                              dis=NONE) header.from=example.com";

    #[test]
    fn a_mail_that_passed_gmails_check_is_not_marked() {
        assert!(!checked_mail(&[GMAIL_PASS]).sender_unverified);
        assert!(!checked_mail(&["MX.Google.com; dmarc=pass header.from=Example.COM"]).sender_unverified);
    }

    #[test]
    fn a_mail_that_failed_or_missed_gmails_check_is_marked() {
        assert!(checked_mail(&["mx.google.com; dkim=fail; spf=softfail; dmarc=fail header.from=example.com"]).sender_unverified);
        assert!(checked_mail(&["mx.google.com; dkim=none; spf=none; dmarc=none"]).sender_unverified);
        assert!(checked_mail(&[]).sender_unverified, "no result at all");
        assert!(checked_mail(&["mx.google.com"]).sender_unverified, "a result without checks");
    }

    #[test]
    fn a_result_written_by_the_sender_does_not_count() {
        // Gmail puts its own result on top; one further down came with the mail.
        let forged = "mx.google.com; dmarc=pass header.from=example.com";
        assert!(checked_mail(&["mx.google.com; dmarc=fail header.from=example.com", forged]).sender_unverified);
        // Results of other servers are not Gmail's word.
        assert!(checked_mail(&["mail.example.com; dmarc=pass header.from=example.com"]).sender_unverified);
        assert!(checked_mail(&["mx.google.com.example.net; dmarc=pass header.from=example.com"]).sender_unverified);
    }

    #[test]
    fn a_pass_for_another_domain_does_not_count() {
        assert!(checked_mail(&["mx.google.com; dmarc=pass header.from=example.net"]).sender_unverified);
        assert!(checked_mail(&["mx.google.com; dkim=pass header.i=@example.net; dmarc=none"]).sender_unverified);
        assert!(checked_mail(&["mx.google.com; spf=pass smtp.mailfrom=peter@example.com"]).sender_unverified, "SPF alone");
    }

    #[test]
    fn an_aligned_dkim_pass_counts_without_dmarc() {
        assert!(!checked_mail(&["mx.google.com; dkim=pass header.i=@example.com; dmarc=none"]).sender_unverified);
        assert!(!checked_mail(&["mx.google.com; dkim=pass header.d=mail.example.com"]).sender_unverified);
        assert!(checked_mail(&["mx.google.com; dkim=pass header.d=badexample.com"]).sender_unverified);
    }

    #[test]
    fn comments_and_folding_do_not_change_the_result() {
        let commented = "mx.google.com (with a; semicolon (nested)); dmarc=pass (p=NONE; sp=NONE) header.from=example.com";
        assert!(!checked_mail(&[commented]).sender_unverified);
        let hidden = "mx.google.com; dmarc=fail (dmarc=pass header.from=example.com) header.from=example.com";
        assert!(checked_mail(&[hidden]).sender_unverified, "a pass inside a comment is not a pass");
    }

    #[test]
    fn hermes_mail_is_checked_too() {
        let raw = String::from_utf8(build(&sample()).unwrap()).unwrap();
        assert!(parse(raw.as_bytes()).unwrap().sender_unverified, "mail as built has no result");
        let checked = format!("Authentication-Results: mx.google.com; dmarc=pass header.from=example.com\r\n{raw}");
        assert!(!parse(checked.as_bytes()).unwrap().sender_unverified);
    }

    #[test]
    fn a_marker_that_is_not_exactly_the_known_version_is_refused() {
        for marker in ["", "01", "1 1", "1.0", "1;", "v1"] {
            let raw = format!("From: a@example.com\r\nTo: b@example.com\r\nX-Hermes-Version: {marker}\r\n\r\nhi\r\n");
            assert_eq!(parse(raw.as_bytes()), None, "{marker:?}");
        }
        assert_eq!(parse(b"From: a@example.com\r\nX-Hermes-Version: \xff\xfe\r\n\r\nhi\r\n"), None);
    }
}
