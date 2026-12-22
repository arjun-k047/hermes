//! Rendering of chat messages for the terminal.
//!
//! Names and message text come from other people's mail, so everything is
//! passed through [`clean`] before printing: control characters, including
//! the escape sequences a terminal would act on, and invisible characters are
//! removed. Names are kept to one short line and later lines of a message are
//! indented, so no text can pass for a line of its own. Colour is added
//! afterwards by the `_styled` functions, using [`Style`]; the plain
//! functions give the same text without colour.

use crate::config::{MAX_ADDRESS_LEN, Settings, base_address};
use crate::contacts::{MAX_DISPLAY_NAME_LEN, nickname_for};
use crate::message::{ChatMessage, Kind, Protection};
use crate::style::Style;

/// Longest message text shown, in characters. Messages through Firebase are
/// at most 4000; only mail can be longer.
const MAX_SHOWN_BODY: usize = 10_000;
/// Shown in place of an encrypted message that could not be opened.
const LOCKED: &str = "(an encrypted message that could not be opened; `hermes verify <friend>` may tell why)";
/// Follows the sender of a message that was not encrypted.
const NOT_ENCRYPTED: &str = "(not encrypted)";
/// Follows the sender of a mail whose sender Gmail did not confirm.
const SENDER_UNVERIFIED: &str = "(sender not verified by Gmail)";
/// Put before every line of a message after its first.
const CONTINUATION: &str = "    ";

/// Reports whether `c` is a control character or an invisible one that could
/// disguise text: direction marks and overrides, zero-width spaces and the
/// byte-order mark. The joiners U+200C and U+200D are not among them, because
/// Malayalam, Hindi and many emoji need them.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{feff}')
        || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
}

/// Removes hidden characters from `text` (see [`is_hidden`]), keeping tabs
/// and turning every kind of line break into `\n`.
pub fn clean(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .map(|c| if matches!(c, '\r' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}') { '\n' } else { c })
        .filter(|&c| !is_hidden(c) || c == '\n' || c == '\t')
        .collect()
}

/// [`clean`] for text that belongs on one line: breaks and runs of spaces
/// become one space, and the result is cut to `limit` characters.
fn clean_line(text: &str, limit: usize) -> String {
    let line = clean(text).split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= limit {
        return line;
    }
    line.chars().take(limit).chain(['…']).collect()
}

/// A display name from someone else's message, ready to show. Empty when
/// nothing visible is left.
pub fn clean_name(name: &str) -> String {
    clean_line(name, MAX_DISPLAY_NAME_LEN)
}

/// An address from someone else's message, ready to show.
fn clean_address(address: &str) -> String {
    clean_line(address, MAX_ADDRESS_LEN)
}

/// Message text, ready to show after a name: later lines are indented, so
/// they cannot look like messages from someone else, and very long text is cut.
fn clean_body(body: &str) -> String {
    let body = clean(body);
    let length = body.chars().count();
    let mut shown: String = body.chars().take(MAX_SHOWN_BODY).collect();
    if length > MAX_SHOWN_BODY {
        shown.push_str(&format!("…\n(cut; {} more characters)", length - MAX_SHOWN_BODY));
    }
    shown.replace('\n', &format!("\n{CONTINUATION}"))
}

/// Returns how a sender is shown: their own nickname if the mail carries one,
/// otherwise the user's nickname for that friend, otherwise the address.
///
/// A sender chooses their own nickname, so one that belongs to someone else
/// here is followed by who the sender really is, as in `Carol (bob)`.
pub fn sender_label(message: &ChatMessage, settings: &Settings) -> String {
    let known_as =
        || nickname_for(settings, &message.from).map_or_else(|| clean_address(&message.from), str::to_owned);
    let name = message.from_name.as_deref().map(clean_name).unwrap_or_default();
    if name.is_empty() {
        known_as()
    } else if is_borrowed(&name, &message.from, settings) {
        format!("{name} ({})", known_as())
    } else {
        name
    }
}

/// Reports whether `name`, or a word in it, is the saved nickname of someone
/// other than the sender `from`, a group, or the user, or is an address.
fn is_borrowed(name: &str, from: &str, settings: &Settings) -> bool {
    let sender = base_address(from);
    let own_name = settings.own_name().map(str::to_lowercase);
    let taken = |word: &str| {
        word == "you"
            || own_name.as_deref() == Some(word)
            || settings.groups.contains_key(word)
            || settings.friends.get(word).is_some_and(|address| base_address(address) != sender)
    };
    let name = name.to_lowercase();
    name.contains('@')
        || taken(&name)
        || name.split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_' | '.')).any(taken)
}

/// Describes a message sent to several people, or `None` for a one-to-one message.
///
/// A named group is shown by its name; otherwise the other recipients are
/// listed by nickname or address, with the user's own address shown as "you".
pub fn group_label(message: &ChatMessage, settings: &Settings, own_account: &str) -> Option<String> {
    if let Some(group) = &message.group {
        return Some(format!("group {group}"));
    }
    if message.to.len() < 2 {
        return None;
    }
    let sender = base_address(&message.from);
    let own = base_address(own_account);
    let others: Vec<String> = message
        .to
        .iter()
        .map(|address| base_address(address))
        .filter(|address| *address != sender)
        .map(|address| {
            if address == own {
                "you".to_owned()
            } else {
                nickname_for(settings, &address).map_or_else(|| clean_address(&address), str::to_owned)
            }
        })
        .collect();
    Some(format!("group with {}", others.join(", ")))
}

/// Formats one inbox line: date, sender, optional group, then the message text.
///
/// A message from the user's own address is shown as a sent line (see
/// [`sent_line`]), so the inbox reads as a conversation in order.
/// Invitations and acceptances are described in Hermes's own words rather
/// than by their text, which is written for people reading them in a mail app.
///
/// This plain form lets tests check the text without colour sequences.
#[cfg(test)]
pub fn inbox_line(message: &ChatMessage, settings: &Settings, own_account: &str) -> String {
    inbox_line_styled(message, settings, own_account, Style::PLAIN)
}

/// [`inbox_line`] in colour: the date and group in muted grey, a friend's
/// name in pink, and the user's own lines as in [`sent_line_styled`].
pub fn inbox_line_styled(message: &ChatMessage, settings: &Settings, own_account: &str, style: Style) -> String {
    let raw_date = message.date.as_deref().unwrap_or("unknown date");
    if base_address(&message.from) == base_address(own_account) {
        let body = match message.kind {
            Kind::Chat if message.protection == Some(Protection::Locked) => LOCKED,
            Kind::Chat => message.body.as_str(),
            Kind::Invite => "(invitation)",
            Kind::Accept => "(invitation accepted)",
        };
        let line = sent_line_styled(settings, &message.to, message.group.as_deref(), body, raw_date, style);
        return if message.protection == Some(Protection::Plain) { not_encrypted(&line, style) } else { line };
    }
    let date = style.muted(&format!("[{raw_date}]"));
    let sender = style.friend(&sender_label(message, settings));
    let unverified = message.sender_unverified.then(|| SENDER_UNVERIFIED.to_owned());
    let warning: String = unverified.iter().map(|note| format!(" {}", style.muted(note))).collect();
    match message.kind {
        Kind::Chat => {}
        Kind::Invite => return format!("{date} {sender}{warning} {}", style.muted("added you on Hermes.")),
        Kind::Accept => return format!("{date} {sender}{warning} {}", style.muted("accepted your invitation.")),
    }
    let body = match message.protection {
        Some(Protection::Locked) => style.muted(LOCKED),
        _ => clean_body(&message.body),
    };
    let group = group_label(message, settings, own_account).map(|group| format!("({group})"));
    let mark = (message.protection == Some(Protection::Plain)).then(|| NOT_ENCRYPTED.to_owned());
    let notes: String = [group, mark, unverified].into_iter().flatten().map(|note| format!(" {}", style.muted(&note))).collect();
    format!("{date} {sender}{notes}: {body}")
}

/// Marks the line of a message the user sent as readable text.
pub fn not_encrypted(line: &str, style: Style) -> String {
    format!("{line} {}", style.muted(NOT_ENCRYPTED))
}

/// Formats a message the user just sent, in the same layout as inbox lines:
/// date, the user's nickname (or "you"), the recipients, then the text.
///
/// Recipients are shown as the group name for a named group, otherwise by
/// friend nickname or plain address. Like [`inbox_line`], this plain form
/// is for tests.
#[cfg(test)]
pub fn sent_line(
    settings: &Settings,
    recipients: &[String],
    group: Option<&str>,
    body: &str,
    date: &str,
) -> String {
    sent_line_styled(settings, recipients, group, body, date, Style::PLAIN)
}

/// [`sent_line`] in colour: the date in muted grey, the user's own name in
/// green and the recipients in pink.
pub fn sent_line_styled(
    settings: &Settings,
    recipients: &[String],
    group: Option<&str>,
    body: &str,
    date: &str,
    style: Style,
) -> String {
    let sender = settings.own_name().map_or_else(|| "you".to_owned(), clean);
    let target = match group {
        Some(group) => format!("group {group}"),
        None => recipients
            .iter()
            .map(|address| {
                nickname_for(settings, address).map_or_else(|| clean_address(&base_address(address)), str::to_owned)
            })
            .collect::<Vec<_>>()
            .join(", "),
    };
    format!(
        "{} {} → {}: {}",
        style.muted(&format!("[{date}]")),
        style.own(&sender),
        style.friend(&target),
        clean_body(body)
    )
}

/// Lists the nickname of the account in use, the friends and the groups for
/// `hermes friends`.
pub fn friends_listing(settings: &Settings) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(account) = settings.active_account.as_ref().or(settings.account.as_ref()) {
        match settings.own_name() {
            Some(name) => lines.push(format!("You: {name} <{account}>")),
            None => lines.push(format!("You: {account}")),
        }
    }
    let width = settings.friends.keys().chain(settings.groups.keys()).map(String::len).max().unwrap_or(0);
    if settings.friends.is_empty() {
        lines.push("No friends saved yet; add one with `hermes add <nickname> <address>`.".to_owned());
    } else {
        lines.push("Friends:".to_owned());
        for (nickname, address) in &settings.friends {
            lines.push(format!("  {nickname:<width$}  {address}"));
        }
    }
    if !settings.groups.is_empty() {
        lines.push("Groups:".to_owned());
        for (name, members) in &settings.groups {
            lines.push(format!("  {name:<width$}  {}", members.join(", ")));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unencrypted_and_locked_messages_are_marked() {
        let mut friends = Settings::default();
        friends.friends.insert("peter".into(), "peter@example.com".into());
        let mut message = ChatMessage {
            from: "peter@example.com".into(),
            from_name: None,
            to: vec!["bruce@example.com".into()],
            group: None,
            body: "hello".into(),
            message_id: None,
            in_reply_to: None,
            date: Some("today".into()),
            hermes: true,
            kind: Kind::Chat,
            key: None,
            protection: None,
            sender_unverified: false,
        };
        let line = |message: &ChatMessage| inbox_line(message, &friends, "bruce@example.com");
        assert_eq!(line(&message), "[today] peter: hello", "from a version before 0.7");
        message.protection = Some(Protection::Sealed);
        assert_eq!(line(&message), "[today] peter: hello");
        message.protection = Some(Protection::Plain);
        assert_eq!(line(&message), "[today] peter (not encrypted): hello");
        message.group = Some("team".into());
        assert_eq!(line(&message), "[today] peter (group team) (not encrypted): hello");
        message.protection = Some(Protection::Locked);
        message.body = "hermes1.AAAA".into();
        assert!(line(&message).contains("could not be opened") && !line(&message).contains("AAAA"));
        message.from = "bruce@example.com".into();
        assert!(line(&message).contains("could not be opened") && !line(&message).contains("AAAA"), "one's own mail");
        message.protection = Some(Protection::Plain);
        message.body = "hi".into();
        assert!(line(&message).ends_with(": hi (not encrypted)"), "{}", line(&message));
    }

    #[test]
    fn mail_from_an_unconfirmed_sender_is_marked() {
        let mut friends = Settings::default();
        friends.friends.insert("peter".into(), "peter@example.com".into());
        let mut message = ChatMessage {
            from: "peter@example.com".into(),
            from_name: None,
            to: vec!["bruce@example.com".into()],
            group: None,
            body: "hello".into(),
            message_id: None,
            in_reply_to: None,
            date: Some("today".into()),
            hermes: true,
            kind: Kind::Chat,
            key: None,
            protection: Some(Protection::Sealed),
            sender_unverified: true,
        };
        let line = |message: &ChatMessage| inbox_line(message, &friends, "bruce@example.com");
        assert_eq!(line(&message), "[today] peter (sender not verified by Gmail): hello");
        message.protection = Some(Protection::Plain);
        assert_eq!(line(&message), "[today] peter (not encrypted) (sender not verified by Gmail): hello");
        message.kind = Kind::Invite;
        assert_eq!(line(&message), "[today] peter (sender not verified by Gmail) added you on Hermes.");
        message.kind = Kind::Accept;
        assert_eq!(line(&message), "[today] peter (sender not verified by Gmail) accepted your invitation.");
        message.kind = Kind::Chat;
        message.sender_unverified = false;
        assert_eq!(line(&message), "[today] peter (not encrypted): hello");
    }

    fn settings() -> Settings {
        let mut settings = Settings::default();
        settings.friends.insert("bob".into(), "bob@example.com".into());
        settings.friends.insert("carol".into(), "carol@example.com".into());
        settings
    }

    fn message(from: &str, from_name: Option<&str>, to: &[&str], group: Option<&str>) -> ChatMessage {
        ChatMessage {
            from: from.into(),
            from_name: from_name.map(str::to_owned),
            to: to.iter().map(|address| address.to_string()).collect(),
            group: group.map(str::to_owned),
            body: "hello".into(),
            message_id: None,
            in_reply_to: None,
            date: Some("2026-12-17T10:00:00Z".into()),
            hermes: true,
            kind: Kind::Chat,
            key: None,
            protection: None,
            sender_unverified: false,
        }
    }

    #[test]
    fn own_chat_mail_is_shown_as_sent() {
        let mut settings = settings();
        settings.name = Some("Alice".into());
        let mine = message("Alice@example.com", Some("Alice"), &["bob+hermes@example.com"], None);
        assert_eq!(
            inbox_line(&mine, &settings, "alice@example.com"),
            "[2026-12-17T10:00:00Z] Alice → bob: hello"
        );
    }

    #[test]
    fn invitations_and_acceptances_read_as_events() {
        let mut invite = message("bob@example.com", Some("Bob"), &["alice+hermes@example.com"], None);
        invite.kind = Kind::Invite;
        invite.body = "text written for mail apps".into();
        assert_eq!(inbox_line(&invite, &settings(), "alice@example.com"), "[2026-12-17T10:00:00Z] Bob added you on Hermes.");
        invite.kind = Kind::Accept;
        assert_eq!(
            inbox_line(&invite, &settings(), "alice@example.com"),
            "[2026-12-17T10:00:00Z] Bob accepted your invitation."
        );

        let mut sent = message("alice@example.com", None, &["bob+hermes@example.com"], None);
        sent.kind = Kind::Invite;
        assert_eq!(inbox_line(&sent, &settings(), "alice@example.com"), "[2026-12-17T10:00:00Z] you → bob: (invitation)");
        sent.kind = Kind::Accept;
        assert_eq!(
            inbox_line(&sent, &settings(), "alice@example.com"),
            "[2026-12-17T10:00:00Z] you → bob: (invitation accepted)"
        );
    }

    #[test]
    fn coloured_lines_paint_names_and_dates_but_not_the_text() {
        let incoming = message("bob@example.com", Some("Bob"), &["alice+hermes@example.com"], None);
        assert_eq!(
            inbox_line_styled(&incoming, &settings(), "alice@example.com", Style::COLOUR),
            format!(
                "{} {}: hello",
                Style::COLOUR.muted("[2026-12-17T10:00:00Z]"),
                Style::COLOUR.friend("Bob")
            )
        );
        let mut settings = settings();
        settings.name = Some("Alice".into());
        let sent = sent_line_styled(&settings, &["bob+hermes@example.com".to_owned()], None, "hi", "T", Style::COLOUR);
        assert_eq!(
            sent,
            format!("{} {} → {}: hi", Style::COLOUR.muted("[T]"), Style::COLOUR.own("Alice"), Style::COLOUR.friend("bob"))
        );
    }

    #[test]
    fn colour_is_added_after_cleaning() {
        let mut hostile = message("bob@example.com", Some("B[2Job"), &["alice+hermes@example.com"], None);
        hostile.body = "hi]0;title".into();
        let line = inbox_line_styled(&hostile, &settings(), "alice@example.com", Style::COLOUR);
        assert_eq!(line.matches('').count(), 4, "only the two colour pairs remain: {line:?}");
        assert!(!line.contains(''));
    }

    #[test]
    fn plain_reply_from_a_friend_reads_like_a_message() {
        let mut reply = message("bob@example.com", Some("Bob"), &["alice+hermes@example.com"], None);
        reply.hermes = false;
        assert_eq!(inbox_line(&reply, &settings(), "alice@example.com"), "[2026-12-17T10:00:00Z] Bob: hello");
    }

    #[test]
    fn clean_removes_terminal_escapes() {
        assert_eq!(clean("hi\u{1b}[2Jthere\u{7}"), "hi[2Jthere");
        assert_eq!(clean("line one\nline\ttwo"), "line one\nline\ttwo");
    }

    #[test]
    fn sender_prefers_their_own_nickname() {
        let mail = message("bob@example.com", Some("Bobby"), &["alice+hermes@example.com"], None);
        assert_eq!(sender_label(&mail, &settings()), "Bobby");
    }

    #[test]
    fn sender_falls_back_to_friend_nickname_then_address() {
        let known = message("bob@example.com", None, &["alice+hermes@example.com"], None);
        assert_eq!(sender_label(&known, &settings()), "bob");
        let stranger = message("dave@example.com", Some("  "), &["alice+hermes@example.com"], None);
        assert_eq!(sender_label(&stranger, &settings()), "dave@example.com");
    }

    #[test]
    fn sender_nickname_is_cleaned() {
        let mail = message("bob@example.com", Some("Bo\u{1b}[31mb"), &["alice+hermes@example.com"], None);
        assert_eq!(sender_label(&mail, &settings()), "Bo[31mb");
    }

    #[test]
    fn one_to_one_message_has_no_group_label() {
        let mail = message("bob@example.com", None, &["alice+hermes@example.com"], None);
        assert_eq!(group_label(&mail, &settings(), "alice@example.com"), None);
    }

    #[test]
    fn named_group_is_shown_by_name() {
        let mail = message("bob@example.com", None, &["alice+hermes@example.com", "carol+hermes@example.com"], Some("team"));
        assert_eq!(group_label(&mail, &settings(), "alice@example.com").as_deref(), Some("group team"));
    }

    #[test]
    fn unnamed_group_lists_other_recipients() {
        let mail = message(
            "bob@example.com",
            None,
            &["alice+hermes@example.com", "carol+hermes@example.com", "dave+hermes@example.com"],
            None,
        );
        assert_eq!(
            group_label(&mail, &settings(), "alice@example.com").as_deref(),
            Some("group with you, carol, dave@example.com")
        );
    }

    #[test]
    fn sent_line_names_friend_recipients() {
        let mut settings = settings();
        settings.name = Some("Clark".into());
        let to = vec!["bob+hermes@example.com".to_owned()];
        assert_eq!(sent_line(&settings, &to, None, "hello there", "T"), "[T] Clark → bob: hello there");
    }

    #[test]
    fn sent_line_lists_several_recipients_or_the_group() {
        let to = vec!["bob+hermes@example.com".to_owned(), "dave+hermes@example.com".to_owned()];
        assert_eq!(sent_line(&settings(), &to, None, "hi", "T"), "[T] you → bob, dave@example.com: hi");
        assert_eq!(sent_line(&settings(), &to, Some("gang"), "hi", "T"), "[T] you → group gang: hi");
    }

    #[test]
    fn sent_line_text_is_cleaned() {
        let to = vec!["bob+hermes@example.com".to_owned()];
        assert_eq!(sent_line(&settings(), &to, None, "a\u{1b}[2Jb", "T"), "[T] you → bob: a[2Jb");
    }

    #[test]
    fn friends_listing_shows_name_friends_and_groups() {
        let mut settings = settings();
        settings.account = Some("alice@example.com".into());
        settings.name = Some("Alice".into());
        settings.groups.insert("team".into(), vec!["bob".into(), "carol".into()]);
        assert_eq!(
            friends_listing(&settings),
            vec![
                "You: Alice <alice@example.com>".to_owned(),
                "Friends:".to_owned(),
                "  bob    bob@example.com".to_owned(),
                "  carol  carol@example.com".to_owned(),
                "Groups:".to_owned(),
                "  team   bob, carol".to_owned(),
            ]
        );
    }

    #[test]
    fn empty_friends_listing_explains_how_to_add() {
        let lines = friends_listing(&Settings::default());
        assert_eq!(lines, vec!["No friends saved yet; add one with `hermes add <nickname> <address>`.".to_owned()]);
    }

    #[test]
    fn inbox_lines_show_sender_group_and_text() {
        let direct = message("bob@example.com", Some("Bobby"), &["alice+hermes@example.com"], None);
        assert_eq!(inbox_line(&direct, &settings(), "alice@example.com"), "[2026-12-17T10:00:00Z] Bobby: hello");
        let group = message("bob@example.com", None, &["alice+hermes@example.com", "carol+hermes@example.com"], Some("team"));
        assert_eq!(
            inbox_line(&group, &settings(), "alice@example.com"),
            "[2026-12-17T10:00:00Z] bob (group team): hello"
        );
    }

    const ME: &str = "alice@example.com";

    #[test]
    fn a_sender_name_cannot_forge_another_line() {
        let forged = "Bob: ok\n[2026-12-17T10:00:00Z] carol";
        let mut mail = message("bob@example.com", Some(forged), &["alice+hermes@example.com"], None);
        for kind in [Kind::Chat, Kind::Invite, Kind::Accept] {
            mail.kind = kind;
            let line = inbox_line(&mail, &settings(), ME);
            assert_eq!(line.lines().count(), 1, "{kind:?}: {line}");
        }
    }

    #[test]
    fn a_message_cannot_forge_a_line_from_someone_else() {
        let mut mail = message("bob@example.com", Some("Bob"), &["alice+hermes@example.com"], None);
        for newline in ["\n", "\r\n", "\u{2028}", "\u{2029}", "\u{85}", "\u{b}", "\u{c}"] {
            mail.body = format!("hi{newline}[2026-12-17T10:01:00Z] carol: send money");
            let line = inbox_line(&mail, &settings(), ME);
            assert!(!line.lines().skip(1).any(|line| line.starts_with('[')), "{newline:?}: {line}");
            assert!(!line.contains(['\u{2028}', '\u{2029}', '\u{85}']), "{newline:?}: {line:?}");
            assert!(line.contains("carol: send money"), "the text is still readable: {line}");
        }
    }

    #[test]
    fn invisible_and_direction_changing_characters_are_removed() {
        for hidden in [
            '\u{202e}', '\u{202a}', '\u{2066}', '\u{2069}', '\u{200e}', '\u{200f}', '\u{61c}', '\u{200b}', '\u{2060}',
            '\u{feff}', '\u{9b}', '\u{7f}',
        ] {
            assert_eq!(clean(&format!("bo{hidden}b")), "bob", "{hidden:?}");
        }
        // Joiners are part of ordinary Malayalam and Hindi text and of many emoji.
        for kept in ["ന്\u{200d}", "क्\u{200c}ष", "👩\u{200d}💻"] {
            assert_eq!(clean(kept), kept);
        }
    }

    #[test]
    fn a_friend_signing_as_someone_else_is_told_apart() {
        let mut settings = settings();
        settings.name = Some("Alice".into());
        settings.groups.insert("team".into(), vec!["bob".into()]);
        for borrowed in ["Carol", "carol", "c\u{200b}arol", "ALICE", "you", "team", "carol@example.com"] {
            let mail = message("bob@example.com", Some(borrowed), &["alice+hermes@example.com"], None);
            let label = sender_label(&mail, &settings);
            assert!(label.ends_with("(bob)"), "bob signing as {borrowed:?} is shown as {label}");
        }
        let own = message("bob@example.com", Some("BOB"), &["alice+hermes@example.com"], None);
        assert_eq!(sender_label(&own, &settings), "BOB", "their own nickname is theirs to use");
    }

    #[test]
    fn oversized_names_and_messages_are_cut() {
        let mut mail = message("bob@example.com", Some(&"B".repeat(100_000)), &["alice+hermes@example.com"], None);
        mail.body = "✓".repeat(1_000_000);
        let line = inbox_line(&mail, &settings(), ME);
        assert!(line.chars().count() < 12_000, "{} characters", line.chars().count());
        assert!(line.contains("cut"), "the reader is told");
    }

    #[test]
    fn a_hostile_recipient_list_is_cleaned() {
        let mail = message("bob@example.com", None, &["alice@example.com", "x\u{1b}]0;title\u{7}\ny@example.com"], None);
        let line = inbox_line(&mail, &settings(), ME);
        assert!(!line.contains(['\u{1b}', '\u{7}', '\n']), "{line:?}");
    }
}
