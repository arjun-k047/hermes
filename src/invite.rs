//! Invitations, chat requests and the accept list.
//!
//! Hermes shows chat mail only from people the user has accepted, that is,
//! saved as a friend. Everyone else can reach the user only through a chat
//! request:
//!
//! 1. Alice runs `hermes invite` and sends the line it prints to Bob by any
//!    route, for example `hermes add alice alice+hermes@example.com`.
//! 2. Bob runs that line. Hermes saves Alice as Bob's friend and sends her an
//!    invitation mail ([`Kind::Invite`]).
//! 3. Alice is shown a chat request from Bob, in `hermes requests`, `hermes
//!    inbox` or the watch window. `hermes accept` saves Bob as her friend and
//!    sends him an acceptance ([`Kind::Accept`]); `hermes ignore` hides his
//!    requests for good.
//!
//! Requests carry no message text into view: a request line shows only the
//! sender's cleaned display name and address. This module holds the parts
//! that need no network.

use anyhow::{Result, bail};

use crate::config::{self, Settings, base_address};
use crate::contacts::{self, nickname_for};
use crate::message::{ChatMessage, Kind};
use crate::view::clean_name;

/// A chat request from someone the user has not accepted yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The sender's address without a plus tag, in lower case.
    pub address: String,
    /// The sender's display name, cleaned for the terminal, when they set one.
    pub name: Option<String>,
    /// Date of the latest invitation, as RFC 3339, when known.
    pub date: Option<String>,
}

/// Derives a friend nickname from a display name, falling back to the local
/// part of `address`.
///
/// ASCII letters and digits are kept in lower case (from the address, also
/// `.`, `-` and `_`), each run of other characters becomes one `-`, and the
/// result is cut to a valid length. Returns `friend` when nothing usable is
/// left, so the result is always a valid nickname.
pub fn suggest_nickname(display_name: Option<&str>, address: &str) -> String {
    let from_name = display_name.map(|name| slug(name, false)).unwrap_or_default();
    if !from_name.is_empty() {
        return from_name;
    }
    let base = base_address(address);
    let local = base.split_once('@').map_or(base.as_str(), |(local, _)| local);
    let from_address = slug(local, true);
    if from_address.is_empty() { "friend".to_owned() } else { from_address }
}

/// Lower-cases `text`, keeps ASCII letters and digits (and `.`, `-` and `_`
/// when `keep_punctuation` is set), turns each run of other characters into
/// one `-`, and cuts the result to the longest valid nickname.
fn slug(text: &str, keep_punctuation: bool) -> String {
    let keep = |c: char| c.is_ascii_alphanumeric() || (keep_punctuation && matches!(c, '.' | '-' | '_'));
    let mut out = String::new();
    let mut gap = false;
    for c in text.chars() {
        if keep(c) {
            if gap && !out.is_empty() {
                out.push('-');
            }
            gap = false;
            out.push(c.to_ascii_lowercase());
        } else {
            gap = true;
        }
    }
    // Every character kept is ASCII, so cutting at a byte count is safe.
    out.truncate(contacts::MAX_NICKNAME_LEN);
    out.trim_end_matches('-').to_owned()
}

/// Returns `wanted` if no friend or group uses it yet, otherwise the first of
/// `wanted-2`, `wanted-3`, … that is free.
pub fn free_nickname(settings: &Settings, wanted: &str) -> String {
    let taken = |name: &str| settings.friends.contains_key(name) || settings.groups.contains_key(name);
    if !taken(wanted) {
        return wanted.to_owned();
    }
    (2u32..)
        .map(|number| {
            let suffix = format!("-{number}");
            let keep = contacts::MAX_NICKNAME_LEN.saturating_sub(suffix.len()).min(wanted.len());
            format!("{}{suffix}", &wanted[..keep])
        })
        .find(|candidate| !taken(candidate))
        .expect("some numbered nickname is free")
}

/// The line `hermes invite` prints for a friend to run.
pub fn invite_command(settings: &Settings, account: &str) -> Result<String> {
    let address = config::plus_address(account.trim())?;
    let nickname = suggest_nickname(settings.own_name(), account);
    Ok(format!("hermes add {nickname} {address}"))
}

/// Text of an invitation mail. Written for a person reading it in a mail app
/// too, since the recipient may not run Hermes yet.
pub fn invite_text(sender: &str, account: &str) -> String {
    format!(
        "{sender} wants to chat with you on Hermes.\n\n\
         If you use Hermes, accept with:\n    hermes accept {}\n\n\
         Hermes is a terminal chat app; messages travel through Firebase, or by email: \
         https://github.com/arjun-k047/hermes",
        base_address(account)
    )
}

/// Text of the mail sent when an invitation is accepted.
pub fn accept_text(sender: &str) -> String {
    format!("{sender} accepted your Hermes invitation. You can chat now.")
}

/// Reports whether `message` is a chat request: an invitation from someone
/// who is neither a saved friend, nor ignored, nor the user. One whose From
/// address could not be saved as a friend cannot be answered, so it is none.
pub fn is_request(message: &ChatMessage, settings: &Settings, own_account: &str) -> bool {
    let sender = base_address(&message.from);
    message.hermes
        && message.kind == Kind::Invite
        && config::validate_address(&sender).is_ok()
        && sender != base_address(own_account)
        && nickname_for(settings, &sender).is_none()
        && !settings.ignored.contains(&sender)
}

/// Returns the chat requests among `messages` (oldest first), one per sender,
/// each with the name and date of that sender's latest invitation, in the
/// order those invitations arrived.
pub fn pending_requests(messages: &[ChatMessage], settings: &Settings, own_account: &str) -> Vec<Request> {
    let mut requests: Vec<Request> = Vec::new();
    for message in messages.iter().filter(|message| is_request(message, settings, own_account)) {
        let address = base_address(&message.from);
        requests.retain(|request| request.address != address);
        let name = message
            .from_name
            .as_deref()
            .map(clean_name)
            .filter(|name| !name.is_empty());
        requests.push(Request { address, name, date: message.date.clone() });
    }
    requests
}

/// Describes a request and how to answer it, with the commands of the watch
/// window when `in_window` is set and of the command line otherwise.
///
/// The line is meant to be copied, and an address may contain characters a
/// shell acts on (`&`, `;`, `$` and others). The sender chose the address, so
/// for one of those no shell command is shown, only the window's.
pub fn request_line(request: &Request, in_window: bool) -> String {
    let address = &request.address;
    let who = match &request.name {
        Some(name) => format!("{name} <{address}>"),
        None => address.clone(),
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '@');
    if !in_window && !address.chars().all(plain) {
        return format!(
            "Chat request from {who}. The address has unusual characters, so do not paste it into a shell: open \
             `hermes watch` and answer there with /accept {address} or /ignore {address}."
        );
    }
    let command = if in_window { "/" } else { "hermes " };
    format!("Chat request from {who}. Answer with {command}accept {address} or {command}ignore {address}.")
}

/// Accepts the request from `address`: saves the sender as a friend and
/// takes them off the ignore list. Returns the nickname used.
///
/// `nickname` is used when given; otherwise one is derived from `known_name`
/// (the display name seen on the request) or the address.
pub fn accept(
    settings: &mut Settings,
    address: &str,
    nickname: Option<&str>,
    known_name: Option<&str>,
) -> Result<String> {
    let address = address.trim();
    config::validate_address(address)?;
    let sender = base_address(address);
    if let Some(existing) = nickname_for(settings, &sender) {
        bail!("{sender} is already your friend {existing}");
    }
    let nickname = match nickname {
        Some(nickname) => {
            let nickname = contacts::validate_nickname(nickname)?;
            if settings.friends.contains_key(&nickname) {
                bail!("{nickname} is already a friend's nickname; choose another");
            }
            nickname
        }
        None => free_nickname(settings, &suggest_nickname(known_name, &sender)),
    };
    // The change is made on a copy, so a failure leaves the settings untouched.
    let mut updated = settings.clone();
    contacts::add_friend(&mut updated, &nickname, &sender)?;
    updated.ignored.remove(&sender);
    *settings = updated;
    Ok(nickname)
}

/// Hides every request from `address`; returns `false` if it was already hidden.
///
/// A saved friend cannot be ignored; they have to be removed first.
pub fn ignore(settings: &mut Settings, address: &str) -> Result<bool> {
    let address = address.trim();
    config::validate_address(address)?;
    let sender = base_address(address);
    if let Some(nickname) = nickname_for(settings, &sender) {
        bail!("{sender} is your friend {nickname}; remove them first with `hermes remove {nickname}`");
    }
    Ok(settings.ignored.insert(sender))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "alice@example.com";

    fn circle() -> Settings {
        let mut settings = Settings { name: Some("Alice".into()), ..Settings::default() };
        settings.friends.insert("bob".into(), "bob@example.com".into());
        settings.groups.insert("team".into(), vec!["bob".into()]);
        settings
    }

    fn invite_from(address: &str, name: Option<&str>, date: &str) -> ChatMessage {
        ChatMessage {
            from: address.into(),
            from_name: name.map(str::to_owned),
            to: vec!["alice+hermes@example.com".into()],
            group: None,
            body: "ignored".into(),
            message_id: None,
            in_reply_to: None,
            date: Some(date.into()),
            hermes: true,
            kind: Kind::Invite,
            key: None,
            protection: None,
            sender_unverified: false,
        }
    }

    #[test]
    fn nicknames_come_from_the_display_name_or_the_address() {
        assert_eq!(suggest_nickname(Some("Erin"), "erin.k@example.com"), "erin");
        assert_eq!(suggest_nickname(Some("Erin Stone"), "es@example.com"), "erin-stone");
        assert_eq!(suggest_nickname(Some("  ** Erin!! "), "es@example.com"), "erin");
        assert_eq!(suggest_nickname(None, "Erin.K+hermes@Example.com"), "erin.k");
        assert_eq!(suggest_nickname(Some("ആലീസ്"), "alice@example.com"), "alice", "no ASCII letters: use the address");
        assert_eq!(suggest_nickname(Some("!!!"), "+tag@example.com"), "friend");
        let long = suggest_nickname(Some(&"x".repeat(50)), "x@example.com");
        assert_eq!(long.len(), 32);
        for name in ["erin", "erin-stone", "erin.k", "friend", long.as_str()] {
            assert!(contacts::validate_nickname(name).is_ok(), "{name} should be valid");
        }
    }

    #[test]
    fn taken_nicknames_get_a_number() {
        let settings = circle();
        assert_eq!(free_nickname(&settings, "carol"), "carol");
        assert_eq!(free_nickname(&settings, "bob"), "bob-2");
        assert_eq!(free_nickname(&settings, "team"), "team-2", "group names count too");
        let mut more = circle();
        more.friends.insert("bob-2".into(), "other@example.com".into());
        assert_eq!(free_nickname(&more, "bob"), "bob-3");
    }

    #[test]
    fn invite_command_names_the_plus_address() {
        assert_eq!(invite_command(&circle(), ME).unwrap(), "hermes add alice alice+hermes@example.com");
        let unnamed = Settings::default();
        assert_eq!(invite_command(&unnamed, "Alice.L@example.com").unwrap(), "hermes add alice.l Alice.L+hermes@example.com");
        assert!(invite_command(&unnamed, "not-an-address").is_err());
    }

    #[test]
    fn invitation_text_explains_how_to_accept() {
        let text = invite_text("Alice", ME);
        assert!(text.contains("Alice"), "{text}");
        assert!(text.contains("hermes accept alice@example.com"), "{text}");
        assert!(accept_text("Bob").contains("Bob"));
    }

    #[test]
    fn only_invitations_from_strangers_are_requests() {
        let settings = circle();
        assert!(is_request(&invite_from("erin@example.com", None, "d"), &settings, ME));
        assert!(!is_request(&invite_from("Bob+hermes@example.com", None, "d"), &settings, ME), "already a friend");
        assert!(!is_request(&invite_from("alice@example.com", None, "d"), &settings, ME), "own invitation");
        let mut chat = invite_from("erin@example.com", None, "d");
        chat.kind = Kind::Chat;
        assert!(!is_request(&chat, &settings, ME), "chat mail from a stranger is not a request");
        let mut plain = invite_from("erin@example.com", None, "d");
        plain.hermes = false;
        assert!(!is_request(&plain, &settings, ME));
        let mut ignoring = circle();
        ignoring.ignored.insert("erin@example.com".into());
        assert!(!is_request(&invite_from("Erin@example.com", None, "d"), &ignoring, ME), "ignored");
    }

    #[test]
    fn pending_requests_keep_one_entry_per_sender() {
        let messages = vec![
            invite_from("erin@example.com", Some("Erin"), "2026-12-17T10:00:00Z"),
            invite_from("bob@example.com", Some("Bob"), "2026-12-17T10:01:00Z"),
            invite_from("dana@example.com", None, "2026-12-17T10:02:00Z"),
            invite_from("Erin+hermes@example.com", Some("Erin M\u{1b}[31m"), "2026-12-17T10:03:00Z"),
        ];
        let requests = pending_requests(&messages, &circle(), ME);
        assert_eq!(
            requests,
            vec![
                Request { address: "dana@example.com".into(), name: None, date: Some("2026-12-17T10:02:00Z".into()) },
                Request {
                    address: "erin@example.com".into(),
                    name: Some("Erin M[31m".into()),
                    date: Some("2026-12-17T10:03:00Z".into()),
                },
            ]
        );
    }

    #[test]
    fn request_lines_show_how_to_answer() {
        let request = Request { address: "erin@example.com".into(), name: Some("Erin".into()), date: None };
        let line = request_line(&request, false);
        assert!(line.contains("Erin <erin@example.com>"), "{line}");
        assert!(line.contains("hermes accept erin@example.com") && line.contains("hermes ignore erin@example.com"), "{line}");
        let in_window = request_line(&request, true);
        assert!(in_window.contains("/accept erin@example.com") && in_window.contains("/ignore erin@example.com"), "{in_window}");
        let unnamed = Request { address: "dana@example.com".into(), name: None, date: None };
        assert!(request_line(&unnamed, false).contains("from dana@example.com"));
    }

    #[test]
    fn accepting_saves_a_friend_and_unignores() {
        let mut settings = circle();
        settings.ignored.insert("erin@example.com".into());
        assert_eq!(accept(&mut settings, "Erin+hermes@example.com", None, Some("Erin")).unwrap(), "erin");
        assert_eq!(settings.friends["erin"], "erin@example.com");
        assert!(settings.ignored.is_empty());

        assert_eq!(accept(&mut settings, "dana@example.com", Some("Dee"), None).unwrap(), "dee");
        assert_eq!(accept(&mut settings, "bobby@example.com", None, Some("Bob")).unwrap(), "bob-2", "nickname taken");
    }

    #[test]
    fn accepting_a_friend_or_bad_input_fails() {
        let mut settings = circle();
        let error = accept(&mut settings, "bob@example.com", None, None).unwrap_err().to_string();
        assert!(error.contains("already"), "{error}");
        assert!(accept(&mut settings, "not-an-address", None, None).is_err());
        assert!(accept(&mut settings, "erin@example.com", Some("bad name!"), None).is_err());
        assert!(accept(&mut settings, "erin@example.com", Some("team"), None).is_err(), "group name");
        assert_eq!(settings, circle(), "nothing changes on failure");
    }

    #[test]
    fn ignoring_hides_requests_once() {
        let mut settings = circle();
        assert!(ignore(&mut settings, "Mallory+hermes@Example.com").unwrap());
        assert!(settings.ignored.contains("mallory@example.com"));
        assert!(!ignore(&mut settings, "mallory@example.com").unwrap(), "already ignored");
        let error = ignore(&mut settings, "bob@example.com").unwrap_err().to_string();
        assert!(error.contains("hermes remove bob"), "{error}");
        assert!(ignore(&mut settings, "nope").is_err());
    }

    #[test]
    fn a_strangers_name_stays_on_one_line() {
        let hostile = invite_from("mallory@example.net", Some("x\n[2026-12-17T10:00:00Z] bob: call me\u{202e}"), "d");
        let request = pending_requests(&[hostile], &circle(), ME).remove(0);
        let line = request_line(&request, false);
        assert_eq!(line.lines().count(), 1, "{line}");
        assert!(!line.contains('\u{202e}'), "{line:?}");
    }

    #[test]
    fn requests_from_unusable_addresses_are_dropped() {
        for bad in ["", "mallory", "a\u{1b}]0;x\u{7}@example.net", "a b@example.net", "a\nb@example.net", "x\"y@example.net"] {
            assert!(pending_requests(&[invite_from(bad, None, "d")], &circle(), ME).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn no_command_to_copy_contains_shell_characters() {
        // These are valid in an address, and a stranger can own such a mailbox.
        for address in [
            "a&calc@example.net",
            "a|b@example.net",
            "a;b@example.net",
            "$(calc)@example.net",
            "`x`@example.net",
            "%path%@example.net",
            "a'b@example.net",
        ] {
            let request = pending_requests(&[invite_from(address, None, "d")], &circle(), ME).remove(0);
            let line = request_line(&request, false);
            assert!(!line.contains(&format!("hermes accept {address}")), "{line}");
            assert!(line.contains("hermes watch"), "another way is offered: {line}");
            assert!(request_line(&request, true).contains(&format!("/accept {address}")), "the window runs no shell");
        }
    }

    #[test]
    fn a_stranger_cannot_avoid_the_ignore_list() {
        let mut settings = circle();
        ignore(&mut settings, "mallory@example.net").unwrap();
        for form in ["MALLORY@example.net", "mallory+new@example.net", " mallory@example.net "] {
            assert!(!is_request(&invite_from(form, Some("Someone new"), "d"), &settings, ME), "{form}");
        }
    }

    #[test]
    fn a_request_named_after_a_friend_gets_its_own_nickname() {
        let mut settings = circle();
        let nickname = accept(&mut settings, "mallory@example.net", None, Some("Bob")).unwrap();
        assert_eq!(nickname, "bob-2");
        assert_eq!(settings.friends["bob"], "bob@example.com", "the friend is not replaced");
        assert!(accept(&mut settings, "eve@example.net", Some("bob"), None).is_err(), "nor by an explicit name");
    }
}
