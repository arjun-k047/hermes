//! Helpers for the receiving side of `hermes watch`, the chat window.
//!
//! The watch loop itself lives in [`crate::transport`]: it keeps one IMAP
//! connection in IDLE, fetches chat mail newer than the last one seen when
//! the server reports a change, and reconnects with growing delays when the
//! connection drops. Typed input is handled by [`crate::chat`] and `main`.
//! This module holds the parts that need no network.

use std::time::Duration;

use crate::config::Settings;
use crate::contacts::nickname_for;
use crate::message::{ChatMessage, HERMES_HEADER, HERMES_VERSION};

/// How long one IDLE command runs before it is renewed.
///
/// RFC 2177 asks clients to renew IDLE within 29 minutes, and Gmail ends idle
/// connections sooner, so ten minutes keeps the connection alive and also
/// bounds how long a silently dropped connection goes unnoticed.
pub const IDLE_REFRESH: Duration = Duration::from_secs(10 * 60);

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

/// IMAP search for chat mail with a UID greater than `after_uid`.
pub fn search_query(after_uid: u32) -> String {
    format!("UID {}:* HEADER {HERMES_HEADER} {HERMES_VERSION}", after_uid.saturating_add(1))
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

/// Decides whether `hermes watch` shows a new message.
///
/// By default only mail from a saved friend is shown; every group member is
/// a saved friend, so this also covers groups. Other senders are skipped
/// without output unless `show_all` is set (`--all`).
///
/// The check uses the From address, never the display name. Hermes does not
/// authenticate the From address, so this filters out unwanted chat mail
/// rather than proving who sent a message.
pub fn should_show(message: &ChatMessage, settings: &Settings, show_all: bool) -> bool {
    show_all || nickname_for(settings, &message.from).is_some()
}

/// Returns `line` followed by the terminal bell when `bell` is set.
pub fn notification(line: &str, bell: bool) -> String {
    if bell { format!("{line}{BELL}") } else { line.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn search_starts_after_the_last_seen_uid() {
        assert_eq!(search_query(41), "UID 42:* HEADER X-Hermes-Version 1");
        assert_eq!(search_query(0), "UID 1:* HEADER X-Hermes-Version 1");
    }

    #[test]
    fn new_uids_are_sorted_and_exclude_seen_ones() {
        assert_eq!(new_uids([44, 42, 43], 41), vec![42, 43, 44]);
        assert_eq!(new_uids([41], 41), Vec::<u32>::new(), "`42:*` can return the newest message, UID 41");
        assert_eq!(new_uids([], 7), Vec::<u32>::new());
    }

    #[test]
    fn idle_is_renewed_well_inside_the_rfc_limit() {
        assert!(IDLE_REFRESH < Duration::from_secs(29 * 60));
        assert!(IDLE_REFRESH >= Duration::from_secs(60));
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
        }
    }

    #[test]
    fn friends_and_group_members_are_shown() {
        assert!(should_show(&from("bob@example.com"), &circle(), false));
        assert!(should_show(&from("Carol+hermes@Example.com"), &circle(), false), "group member, any case or plus tag");
    }

    #[test]
    fn strangers_are_skipped_unless_all_is_set() {
        assert!(!should_show(&from("mallory@example.com"), &circle(), false));
        assert!(should_show(&from("mallory@example.com"), &circle(), true));
    }

    #[test]
    fn a_display_name_matching_a_friend_does_not_count() {
        let mut spoof = from("mallory@example.com");
        spoof.from_name = Some("bob".into());
        assert!(!should_show(&spoof, &circle(), false));
    }

    #[test]
    fn nothing_is_shown_without_saved_friends() {
        assert!(!should_show(&from("bob@example.com"), &Settings::default(), false));
    }

    #[test]
    fn notification_rings_the_bell_only_when_asked() {
        assert_eq!(notification("[t] bob: hi", true), "[t] bob: hi\u{7}");
        assert_eq!(notification("[t] bob: hi", false), "[t] bob: hi");
    }
}
