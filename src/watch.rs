//! Helpers for the receiving side of `hermes watch`, the chat window.
//!
//! The watch loop itself lives in [`crate::transport`]: it keeps one IMAP
//! connection in IDLE, fetches mail newer than the last one seen when the
//! server reports a change, and reconnects with growing delays when the
//! connection drops. "Chat mail" here means Hermes mail (with the marker
//! header) or any mail from a saved friend, which is how replies written in
//! a mail app are found; [`chat_criteria`] builds that search and
//! [`should_show`] / [`shown_in_inbox`] decide what is displayed. Typed lines
//! are read and the window's output is printed by [`crate::console`], parsed by
//! [`crate::chat`] and acted on in `main`. This module holds the parts that
//! need no network.

use std::collections::HashSet;
use std::time::Duration;

use crate::config::{Settings, base_address, validate_address};
use crate::contacts::nickname_for;
use crate::message::{ChatMessage, HERMES_HEADER, HERMES_VERSION, Protection};

/// How long one IDLE command runs before it is renewed.
///
/// RFC 2177 asks clients to renew IDLE within 29 minutes, but Gmail resets
/// connections that stay in one IDLE command for about ten minutes, which
/// shows up as a failure to end IDLE. Renewing every nine minutes stays ahead
/// of that and also bounds how long a silently dropped connection goes
/// unnoticed. Drops that still happen are handled by reconnecting.
pub const IDLE_REFRESH: Duration = Duration::from_secs(9 * 60);

/// Terminal bell, written after a new message unless `--quiet` is given.
pub const BELL: char = '\u{7}';

/// First and longest delay before reconnecting.
const FIRST_RETRY: Duration = Duration::from_secs(5);
const LONGEST_RETRY: Duration = Duration::from_secs(60);

/// Something the watch loop reports to the caller.
#[derive(Debug, PartialEq, Eq)]
pub enum WatchEvent<'a> {
    /// Logged in and watching `folder`.
    Connected { folder: &'a str },
    /// A new chat message arrived.
    Message(&'a ChatMessage),
    /// The connection failed; the loop reconnects after `retry_in`.
    Disconnected { error: String, retry_in: Duration },
    /// Something the user should know; watching goes on.
    Notice(String),
}

/// Reconnect delays that double from five seconds up to one minute.
#[derive(Debug, Default)]
pub struct Backoff {
    failures: u32,
}

impl Backoff {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the delay before the next reconnect attempt and counts the failure.
    pub fn next_delay(&mut self) -> Duration {
        // 5 s doubled per earlier failure; past 2^4 the cap applies anyway,
        // so the exponent is clamped to keep the multiplication small.
        let factor = 1u32 << self.failures.min(4);
        self.failures = self.failures.saturating_add(1);
        (FIRST_RETRY * factor).min(LONGEST_RETRY)
    }

    /// Starts again from the shortest delay, after a successful connection.
    pub fn reset(&mut self) {
        self.failures = 0;
    }
}

/// IMAP search criteria for chat mail: mail carrying the Hermes marker
/// header, or any mail from one of `friend_addresses`.
///
/// Replies written in an ordinary mail app have no marker, so mail from saved
/// friends is matched by sender as well. IMAP `FROM` matches a substring, so
/// callers check the exact address again after fetching.
pub fn chat_criteria(friend_addresses: &[String]) -> String {
    // IMAP OR takes exactly two keys, so the list is nested from the right:
    // OR a OR b c. Addresses are validated (no quotes or spaces), so quoting
    // them is enough.
    let mut keys: Vec<String> = vec![format!("HEADER {HERMES_HEADER} {HERMES_VERSION}")];
    keys.extend(friend_addresses.iter().map(|address| format!("FROM \"{address}\"")));
    let last = keys.pop().expect("the marker key is always present");
    keys.into_iter().rev().fold(last, |rest, key| format!("OR {key} {rest}"))
}

/// IMAP search for mail matching `criteria` with a UID greater than `after_uid`.
pub fn search_query(after_uid: u32, criteria: &str) -> String {
    format!("UID {}:* {criteria}", after_uid.saturating_add(1))
}

/// Returns the UIDs greater than `after_uid`, oldest first.
///
/// An IMAP range such as `42:*` always matches the newest message even when
/// its UID is below 42, so results are filtered again here.
pub fn new_uids(found: impl IntoIterator<Item = u32>, after_uid: u32) -> Vec<u32> {
    let mut uids: Vec<u32> = found.into_iter().filter(|&uid| uid > after_uid).collect();
    uids.sort_unstable();
    uids.dedup();
    uids
}

/// Recognises an encrypted mail that was delivered again. Anyone who can write
/// to a mailbox can put an old one there once more, and it still opens.
#[derive(Debug, Default)]
pub struct Repeats(HashSet<(String, String)>);

impl Repeats {
    /// Whether `message` has not been asked about before. Always true for mail
    /// that was not encrypted: its sender and ID prove nothing.
    pub fn is_new(&mut self, message: &ChatMessage) -> bool {
        match (&message.message_id, message.protection) {
            (Some(id), Some(Protection::Sealed)) => self.0.insert((base_address(&message.from), id.clone())),
            _ => true,
        }
    }
}

/// `messages` with each encrypted mail only once, in the same order.
pub fn without_repeats(mut messages: Vec<ChatMessage>) -> Vec<ChatMessage> {
    let mut repeats = Repeats::default();
    messages.retain(|message| repeats.is_new(message));
    messages
}

/// Decides whether `hermes watch` shows a new message.
///
/// Only mail from accepted people, that is saved friends (every group member
/// is one), is shown: Hermes mail of any kind and ordinary mail such as a
/// reply written in a mail app. Mail from the user's own address is never
/// shown, because the window prints what the user sends as they send it. An
/// invitation from anyone else is a chat request instead; see
/// [`crate::invite::is_request`].
///
/// The check uses the From address, never the display name. Hermes does not
/// authenticate the From address, so this filters out unwanted mail rather
/// than proving who sent a message.
pub fn should_show(message: &ChatMessage, settings: &Settings, own_account: &str) -> bool {
    base_address(&message.from) != base_address(own_account) && nickname_for(settings, &message.from).is_some()
}

/// Decides whether `hermes inbox` lists a message.
///
/// Like the watch window, the inbox lists mail from saved friends only. It
/// also lists the user's own Hermes mail, shown as sent lines, so the
/// conversation reads in order; the user's own ordinary mail never appears.
pub fn shown_in_inbox(message: &ChatMessage, settings: &Settings, own_account: &str) -> bool {
    let own = base_address(&message.from) == base_address(own_account);
    if own { message.hermes } else { nickname_for(settings, &message.from).is_some() }
}

/// The recipients `/r` answers for a message shown in the chat window.
///
/// A message to a group saved here under the same name is answered to that
/// group, if the sender is in it; otherwise the answer would miss them. Any
/// other message to several people is answered to its sender and every other
/// recipient, so the whole conversation sees the answer. A one-to-one message
/// is answered to its sender.
///
/// On Firebase the recipient list is whatever the sender wrote, so entries
/// that are not addresses are left out: they could otherwise be read as a
/// nickname, a group or several recipients.
pub fn reply_target(message: &ChatMessage, settings: &Settings, own_account: &str) -> String {
    let sender_nickname = nickname_for(settings, &message.from);
    if let Some(group) = &message.group
        && let Some(members) = settings.groups.get(group)
        && members.iter().any(|member| Some(member.as_str()) == sender_nickname)
    {
        return group.clone();
    }
    let own = base_address(own_account);
    let mut addresses: Vec<String> = vec![base_address(&message.from)];
    for address in message.to.iter().map(|address| base_address(address)) {
        if address != own && !addresses.contains(&address) && validate_address(&address).is_ok() {
            addresses.push(address);
        }
    }
    addresses.join(",")
}

/// Returns `line` followed by the terminal bell when `bell` is set.
pub fn notification(line: &str, bell: bool) -> String {
    if bell { format!("{line}{BELL}") } else { line.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Kind;

    #[test]
    fn backoff_doubles_up_to_one_minute() {
        let mut backoff = Backoff::new();
        let delays: Vec<u64> = (0..7).map(|_| backoff.next_delay().as_secs()).collect();
        assert_eq!(delays, vec![5, 10, 20, 40, 60, 60, 60]);
    }

    #[test]
    fn backoff_resets_after_success() {
        let mut backoff = Backoff::new();
        backoff.next_delay();
        backoff.next_delay();
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_secs(5));
    }

    #[test]
    fn many_failures_do_not_overflow() {
        let mut backoff = Backoff { failures: u32::MAX - 1 };
        assert_eq!(backoff.next_delay(), Duration::from_secs(60));
        assert_eq!(backoff.next_delay(), Duration::from_secs(60));
    }

    #[test]
    fn criteria_match_the_marker_or_a_friend() {
        assert_eq!(chat_criteria(&[]), "HEADER X-Hermes-Version 1");
        assert_eq!(
            chat_criteria(&["bob@example.com".to_owned()]),
            "OR HEADER X-Hermes-Version 1 FROM \"bob@example.com\""
        );
        assert_eq!(
            chat_criteria(&["bob@example.com".to_owned(), "carol@example.com".to_owned()]),
            "OR HEADER X-Hermes-Version 1 OR FROM \"bob@example.com\" FROM \"carol@example.com\""
        );
    }

    #[test]
    fn search_starts_after_the_last_seen_uid() {
        assert_eq!(search_query(41, "HEADER X-Hermes-Version 1"), "UID 42:* HEADER X-Hermes-Version 1");
        assert_eq!(search_query(0, "FROM \"bob@example.com\""), "UID 1:* FROM \"bob@example.com\"");
    }

    #[test]
    fn new_uids_are_sorted_and_exclude_seen_ones() {
        assert_eq!(new_uids([44, 42, 43], 41), vec![42, 43, 44]);
        assert_eq!(new_uids([41], 41), Vec::<u32>::new(), "`42:*` can return the newest message, UID 41");
        assert_eq!(new_uids([], 7), Vec::<u32>::new());
    }

    #[test]
    fn idle_is_renewed_before_gmail_drops_an_idle_connection() {
        // Gmail has been seen resetting connections left in IDLE for ten minutes.
        assert!(IDLE_REFRESH < Duration::from_secs(10 * 60));
        assert_eq!(IDLE_REFRESH, Duration::from_secs(9 * 60));
    }

    fn circle() -> Settings {
        let mut settings = Settings::default();
        settings.friends.insert("bob".into(), "bob@example.com".into());
        settings.friends.insert("carol".into(), "carol@example.com".into());
        settings.groups.insert("team".into(), vec!["carol".into()]);
        settings
    }

    fn from(address: &str) -> ChatMessage {
        ChatMessage {
            from: address.into(),
            from_name: Some("Someone".into()),
            to: vec!["alice+hermes@example.com".into()],
            group: None,
            body: "hi".into(),
            message_id: None,
            in_reply_to: None,
            date: None,
            hermes: true,
            kind: Kind::Chat,
            key: None,
            protection: None,
            sender_unverified: false,
        }
    }

    fn plain(address: &str) -> ChatMessage {
        ChatMessage { hermes: false, ..from(address) }
    }

    const ME: &str = "alice@example.com";

    #[test]
    fn friends_and_group_members_are_shown() {
        assert!(should_show(&from("bob@example.com"), &circle(), ME));
        assert!(should_show(&from("Carol+hermes@Example.com"), &circle(), ME), "group member, any case or plus tag");
    }

    #[test]
    fn strangers_are_never_shown() {
        assert!(!should_show(&from("mallory@example.com"), &circle(), ME));
        let invite = ChatMessage { kind: Kind::Invite, ..from("mallory@example.com") };
        assert!(!should_show(&invite, &circle(), ME), "a stranger's invitation is a request, not a message");
    }

    #[test]
    fn invitations_and_acceptances_from_friends_are_shown() {
        for kind in [Kind::Invite, Kind::Accept] {
            assert!(should_show(&ChatMessage { kind, ..from("bob@example.com") }, &circle(), ME));
        }
    }

    #[test]
    fn a_display_name_matching_a_friend_does_not_count() {
        let mut spoof = from("mallory@example.com");
        spoof.from_name = Some("bob".into());
        assert!(!should_show(&spoof, &circle(), ME));
    }

    #[test]
    fn nothing_is_shown_without_saved_friends() {
        assert!(!should_show(&from("bob@example.com"), &Settings::default(), ME));
    }

    #[test]
    fn plain_replies_from_friends_are_shown() {
        assert!(should_show(&plain("bob@example.com"), &circle(), ME));
    }

    #[test]
    fn plain_mail_from_strangers_is_never_shown() {
        assert!(!should_show(&plain("newsletter@example.com"), &circle(), ME));
    }

    #[test]
    fn own_mail_is_not_shown_in_the_window() {
        assert!(!should_show(&from("Alice+hermes@example.com"), &circle(), ME), "already printed when sent");
        assert!(!should_show(&plain(ME), &circle(), ME));
    }

    #[test]
    fn inbox_lists_mail_from_friends_and_own_chat_mail() {
        assert!(shown_in_inbox(&from("bob@example.com"), &circle(), ME));
        assert!(!shown_in_inbox(&from("mallory@example.com"), &circle(), ME), "not accepted");
        assert!(shown_in_inbox(&from(ME), &circle(), ME), "own chat mail, shown as sent");
        assert!(shown_in_inbox(&plain("bob@example.com"), &circle(), ME), "plain reply from a friend");
        assert!(!shown_in_inbox(&plain("newsletter@example.com"), &circle(), ME));
        assert!(!shown_in_inbox(&plain(ME), &circle(), ME), "own ordinary mail");
    }

    #[test]
    fn replies_go_to_the_sender_or_the_whole_conversation() {
        let one = from("Bob+hermes@example.com");
        assert_eq!(reply_target(&one, &circle(), ME), "bob@example.com");

        let mut several = from("bob@example.com");
        several.to = vec!["alice+hermes@example.com".into(), "carol+hermes@example.com".into(), "bob+hermes@example.com".into()];
        assert_eq!(reply_target(&several, &circle(), ME), "bob@example.com,carol@example.com", "everyone but me");

        let mut team = several.clone();
        team.group = Some("team".into());
        let mut with_bob = circle();
        with_bob.groups.insert("team".into(), vec!["bob".into(), "carol".into()]);
        assert_eq!(reply_target(&team, &with_bob, ME), "team", "a group saved under the same name");
        team.group = Some("unknown".into());
        assert_eq!(reply_target(&team, &circle(), ME), "bob@example.com,carol@example.com");
    }

    #[test]
    fn notification_rings_the_bell_only_when_asked() {
        assert_eq!(notification("[t] bob: hi", true), "[t] bob: hi\u{7}");
        assert_eq!(notification("[t] bob: hi", false), "[t] bob: hi");
    }

    #[test]
    fn a_reply_goes_only_to_addresses_in_the_message() {
        // On Firebase the recipient list is text chosen by the sender. Without
        // checks, "carol" would be looked up as a nickname, "team" as a group,
        // and a comma would add another recipient.
        let mut mail = from("bob@example.com");
        mail.to = [ME, "carol", "team", "x@example.net,mallory@example.net", "", "y\n@example.net"].map(str::to_owned).to_vec();
        assert_eq!(reply_target(&mail, &circle(), ME), "bob@example.com");
    }

    #[test]
    fn a_group_reply_always_includes_the_writer() {
        // Bob uses a group name that here stands for people without him.
        let mut mail = from("bob@example.com");
        mail.group = Some("team".into());
        assert_eq!(reply_target(&mail, &circle(), ME), "bob@example.com");
    }

    #[test]
    fn look_alike_senders_are_not_friends() {
        let mut circle = circle();
        circle.friends.insert("mike".into(), "mike@example.com".into());
        for spoof in [
            "mi\u{212a}e@example.com",
            "mike@example.com.example.net",
            "mike@example.com@example.net",
            "mike",
            "<mike@example.com>",
            "mike@example.com\u{0}",
        ] {
            assert!(!should_show(&from(spoof), &circle, ME), "{spoof:?}");
            assert!(!shown_in_inbox(&from(spoof), &circle, ME), "{spoof:?}");
        }
    }
}
