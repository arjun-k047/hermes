//! Rendering of chat messages for the terminal.
//!
//! Names and message text come from other people's mail, so everything is
//! passed through [`clean`] before printing: control characters, including
//! the escape sequences a terminal would act on, are removed. Colour is added
//! afterwards by the `_styled` functions, using [`Style`]; the plain
//! functions give the same text without colour.

use crate::config::{Settings, base_address};
use crate::contacts::nickname_for;
use crate::message::{ChatMessage, Kind};
use crate::style::Style;

/// Removes control characters from `text`, keeping line breaks and tabs.
pub fn clean(text: &str) -> String {
    text.chars().filter(|&c| !c.is_control() || c == '\n' || c == '\t').collect()
}

/// Returns how a sender is shown: their own nickname if the mail carries one,
/// otherwise the user's nickname for that friend, otherwise the address.
pub fn sender_label(message: &ChatMessage, settings: &Settings) -> String {
    let own_name = message
        .from_name
        .as_deref()
        .map(|name| clean(name).trim().to_owned())
        .filter(|name| !name.is_empty());
    own_name
        .or_else(|| nickname_for(settings, &message.from).map(str::to_owned))
        .unwrap_or_else(|| clean(&message.from))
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
                nickname_for(settings, &address).map_or_else(|| clean(&address), str::to_owned)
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
            Kind::Chat => message.body.as_str(),
            Kind::Invite => "(invitation)",
            Kind::Accept => "(invitation accepted)",
        };
        return sent_line_styled(settings, &message.to, message.group.as_deref(), body, raw_date, style);
    }
    let date = style.muted(&format!("[{raw_date}]"));
    let sender = style.friend(&sender_label(message, settings));
    match message.kind {
        Kind::Chat => {}
        Kind::Invite => return format!("{date} {sender} {}", style.muted("added you on Hermes.")),
        Kind::Accept => return format!("{date} {sender} {}", style.muted("accepted your invitation.")),
    }
    let body = clean(&message.body);
    match group_label(message, settings, own_account) {
        Some(group) => format!("{date} {sender} {}: {body}", style.muted(&format!("({group})"))),
        None => format!("{date} {sender}: {body}"),
    }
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
                nickname_for(settings, address).map_or_else(|| clean(&base_address(address)), str::to_owned)
            })
            .collect::<Vec<_>>()
            .join(", "),
    };
    format!(
        "{} {} → {}: {}",
        style.muted(&format!("[{date}]")),
        style.own(&sender),
        style.friend(&target),
        clean(body)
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
        settings.name = Some("Aju".into());
        let to = vec!["bob+hermes@example.com".to_owned()];
        assert_eq!(sent_line(&settings, &to, None, "hello there", "T"), "[T] Aju → bob: hello there");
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
}
