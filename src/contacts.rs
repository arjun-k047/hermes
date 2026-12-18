//! Nicknames, friends, groups and recipient resolution.
//!
//! Friends map a short nickname to a mail address; groups map a name to a
//! list of friend nicknames. Both live in [`Settings`] and share one
//! namespace, so a name always refers to exactly one friend or one group.
//! Names are matched without regard to case and stored in lower case.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};

use crate::config::{self, Settings};
use crate::view::is_hidden;

/// Longest accepted friend or group name.
pub const MAX_NICKNAME_LEN: usize = 32;
/// Longest accepted display name for the user's own nickname.
pub const MAX_DISPLAY_NAME_LEN: usize = 40;

/// Recipients of one outgoing message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipients {
    /// Plus-tagged addresses, without duplicates, in the order given.
    pub addresses: Vec<String>,
    /// Group name, when the message was addressed to exactly one named group.
    pub group: Option<String>,
}

/// Validates a friend or group name and returns it in lower case.
///
/// Names use ASCII letters, digits, `-`, `_` and `.`, so they can never be
/// mistaken for an address or a comma-separated list.
pub fn validate_nickname(nickname: &str) -> Result<String> {
    let name = nickname.trim();
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if name.is_empty() || name.len() > MAX_NICKNAME_LEN || !name.chars().all(allowed) {
        bail!(
            "{name:?} is not a valid name; use up to {MAX_NICKNAME_LEN} letters, digits, '-', '_' or '.'"
        );
    }
    Ok(name.to_ascii_lowercase())
}

/// Validates the user's own nickname, sent as the From display name.
///
/// Spaces and non-ASCII letters are allowed; control characters and the
/// characters that delimit addresses are not.
pub fn validate_display_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        bail!("the nickname is empty");
    }
    if name.chars().count() > MAX_DISPLAY_NAME_LEN {
        bail!("the nickname is longer than {MAX_DISPLAY_NAME_LEN} characters");
    }
    if name.chars().any(|c| is_hidden(c) || matches!(c, '<' | '>' | '"' | '\\')) {
        bail!("the nickname may not contain control characters or < > \" \\");
    }
    Ok(name.to_owned())
}

/// Saves `address` under `nickname`; returns `true` if an existing friend was updated.
pub fn add_friend(settings: &mut Settings, nickname: &str, address: &str) -> Result<bool> {
    let nickname = validate_nickname(nickname)?;
    let address = address.trim();
    config::validate_address(address)?;
    if settings.groups.contains_key(&nickname) {
        bail!("{nickname} is already a group name; choose another nickname");
    }
    Ok(settings.friends.insert(nickname, address.to_owned()).is_some())
}

/// Removes the friend `nickname`, also from every group, and returns their address.
///
/// Groups left without members are deleted.
pub fn remove_friend(settings: &mut Settings, nickname: &str) -> Option<String> {
    let nickname = nickname.trim().to_ascii_lowercase();
    let address = settings.friends.remove(&nickname)?;
    for members in settings.groups.values_mut() {
        members.retain(|member| *member != nickname);
    }
    settings.groups.retain(|_, members| !members.is_empty());
    Some(address)
}

/// Saves the group `name` with the comma-separated friend nicknames in `members`.
///
/// Returns `true` if an existing group was replaced.
pub fn set_group(settings: &mut Settings, name: &str, members: &str) -> Result<bool> {
    let name = validate_nickname(name)?;
    if settings.friends.contains_key(&name) {
        bail!("{name} is already a friend's nickname; choose another group name");
    }
    let mut list: Vec<String> = Vec::new();
    for member in members.split(',').map(str::trim).filter(|member| !member.is_empty()) {
        let member = validate_nickname(member)?;
        if !settings.friends.contains_key(&member) {
            bail!("{member} is not a saved friend; add them first with `hermes add {member} <address>`");
        }
        if !list.contains(&member) {
            list.push(member);
        }
    }
    if list.is_empty() {
        bail!("a group needs at least one friend, for example `hermes group {name} bob,carol`");
    }
    Ok(settings.groups.insert(name, list).is_some())
}

/// Removes the group `name`; returns `true` if it existed.
pub fn remove_group(settings: &mut Settings, name: &str) -> bool {
    settings.groups.remove(&name.trim().to_ascii_lowercase()).is_some()
}

/// Resolves a comma-separated recipient list of addresses, nicknames and group names.
///
/// Every address is converted to its `+hermes` form, and the same mailbox
/// listed twice (with or without a plus tag, in any case) is kept once.
pub fn resolve_recipients(settings: &Settings, spec: &str) -> Result<Recipients> {
    resolve_recipients_with(settings, spec, &ShownNames::default())
}

/// The nicknames friends' own messages carry, as the chat window shows them,
/// so a reply can name a friend the way the window does.
///
/// A friend saved as `bob` may sign their messages "Bobby"; once such a
/// message has been shown, `Bobby hi` reaches them too. Names are matched
/// without regard to case. Only names that can be typed as one word are kept.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShownNames {
    /// Lower-case name to the addresses (without plus tags) that used it.
    names: BTreeMap<String, BTreeSet<String>>,
}

impl ShownNames {
    /// Records that a message from `address` was shown under `name`.
    pub fn record(&mut self, name: &str, address: &str) {
        let name = name.trim();
        if name.is_empty() || name.contains(|c: char| c.is_whitespace() || c == ',' || c == '@') {
            return;
        }
        self.names.entry(name.to_lowercase()).or_default().insert(config::base_address(address));
    }

    /// The addresses that used `name`, if any.
    fn addresses(&self, name: &str) -> Option<&BTreeSet<String>> {
        self.names.get(&name.trim().to_lowercase())
    }
}

/// Like [`resolve_recipients`], but a name the chat window has shown on a
/// friend's messages also counts (see [`ShownNames`]).
///
/// When a shown name could mean two people, because two friends use it or it
/// is also a saved nickname or group for someone else, the error says so
/// rather than guessing.
pub fn resolve_recipients_with(settings: &Settings, spec: &str, shown: &ShownNames) -> Result<Recipients> {
    let tokens: Vec<&str> = spec.split(',').map(str::trim).filter(|token| !token.is_empty()).collect();
    if tokens.is_empty() {
        bail!("no recipients given");
    }

    let mut addresses: Vec<String> = Vec::new();
    let mut add = |address: &str| -> Result<()> {
        let address = config::plus_address(address)?;
        let base = config::base_address(&address);
        if !addresses.iter().any(|known| config::base_address(known) == base) {
            addresses.push(address);
        }
        Ok(())
    };

    let mut group = None;
    for token in &tokens {
        if token.contains('@') {
            add(token)?;
            continue;
        }
        let saved = validate_nickname(token).ok();
        let saved_friend = saved.as_ref().and_then(|name| settings.friends.get(name));
        let saved_group = saved.as_ref().filter(|name| settings.groups.contains_key(*name));
        if let Some(users) = shown.addresses(token) {
            let others: Vec<&str> = users
                .iter()
                .map(String::as_str)
                .filter(|address| saved_friend.is_none_or(|friend| config::base_address(friend) != *address))
                .collect();
            if users.len() > 1 {
                bail!(
                    "{token} is the name of more than one friend ({}); use their saved nicknames",
                    users.iter().cloned().collect::<Vec<_>>().join(", ")
                );
            }
            if let (Some(friend), Some(other)) = (saved_friend, others.first()) {
                bail!(
                    "{token} is your nickname for {friend}, but {other} also signs messages as {token}; use the \
                     address of the one you mean"
                );
            }
            if let (Some(_), Some(other)) = (saved_group, others.first()) {
                bail!("{token} is a group, but {other} also signs messages as {token}; use their address or nickname");
            }
            if saved_friend.is_none() && saved_group.is_none() {
                let address = users.iter().next().expect("a recorded name has an address");
                add(address)?;
                continue;
            }
        }
        let name = validate_nickname(token)?;
        if let Some(address) = settings.friends.get(&name) {
            add(address)?;
        } else if let Some(members) = settings.groups.get(&name) {
            for member in members {
                let Some(address) = settings.friends.get(member) else {
                    bail!("group {name} lists {member}, who is not a saved friend");
                };
                add(address)?;
            }
            if tokens.len() == 1 {
                group = Some(name);
            }
        } else {
            bail!("{name} is not a saved friend or group; add them with `hermes add {name} <address>`");
        }
    }
    Ok(Recipients { addresses, group })
}

/// Returns the addresses of all saved friends, without plus tags, in lower
/// case, sorted and without duplicates. Used to find replies from friends
/// that were written in an ordinary mail app.
pub fn friend_addresses(settings: &Settings) -> Vec<String> {
    let mut addresses: Vec<String> = settings.friends.values().map(|address| config::base_address(address)).collect();
    addresses.sort();
    addresses.dedup();
    addresses
}

/// Returns the nickname of the friend whose address matches `address`, ignoring plus tags.
pub fn nickname_for<'s>(settings: &'s Settings, address: &str) -> Option<&'s str> {
    let target = config::base_address(address);
    settings
        .friends
        .iter()
        .find(|(_, known)| config::base_address(known) == target)
        .map(|(nickname, _)| nickname.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(pairs: &[(&str, &str)]) -> ShownNames {
        let mut names = ShownNames::default();
        for (name, address) in pairs {
            names.record(name, address);
        }
        names
    }

    #[test]
    fn a_shown_name_reaches_the_friend_who_used_it() {
        let mut settings = Settings::default();
        add_friend(&mut settings, "aju1", "knight@example.com").unwrap();
        let names = shown(&[("Mr.knight", "Knight+hermes@Example.com")]);
        for spec in ["Mr.knight", "mr.KNIGHT", "mr.knight,aju1"] {
            assert_eq!(
                resolve_recipients_with(&settings, spec, &names).unwrap().addresses,
                vec!["knight+hermes@example.com".to_owned()],
                "{spec}"
            );
        }
        assert!(resolve_recipients(&settings, "Mr.knight").is_err(), "only the chat window knows shown names");
    }

    #[test]
    fn unusual_shown_names_still_work() {
        let settings = Settings::default();
        let names = shown(&[("ആലീസ്", "alice@example.com"), ("Two Words", "bob@example.com")]);
        assert_eq!(
            resolve_recipients_with(&settings, "ആലീസ്", &names).unwrap().addresses,
            vec!["alice+hermes@example.com".to_owned()]
        );
        assert!(resolve_recipients_with(&settings, "Two", &names).is_err(), "names with spaces are not kept");
    }

    #[test]
    fn a_name_used_by_two_friends_is_not_guessed() {
        let settings = Settings::default();
        let names = shown(&[("Sam", "sam.a@example.com"), ("sam", "sam.b@example.com")]);
        let error = resolve_recipients_with(&settings, "sam", &names).unwrap_err().to_string();
        assert!(error.contains("more than one friend") && error.contains("sam.a@example.com"), "{error}");
    }

    #[test]
    fn a_shown_name_that_is_also_a_saved_nickname() {
        let mut settings = Settings::default();
        add_friend(&mut settings, "bob", "bob@example.com").unwrap();
        settings.groups.insert("team".into(), vec!["bob".into()]);
        let same_person = shown(&[("Bob", "bob@example.com")]);
        assert_eq!(
            resolve_recipients_with(&settings, "bob", &same_person).unwrap().addresses,
            vec!["bob+hermes@example.com".to_owned()]
        );
        let someone_else = shown(&[("Bob", "robert@example.com"), ("Team", "teamster@example.com")]);
        let error = resolve_recipients_with(&settings, "bob", &someone_else).unwrap_err().to_string();
        assert!(error.contains("robert@example.com") && error.contains("bob@example.com"), "{error}");
        let error = resolve_recipients_with(&settings, "team", &someone_else).unwrap_err().to_string();
        assert!(error.contains("is a group"), "{error}");
    }

    fn settings_with_friends() -> Settings {
        let mut settings = Settings::default();
        add_friend(&mut settings, "Bob", "bob@example.com").unwrap();
        add_friend(&mut settings, "carol", "carol@example.com").unwrap();
        settings
    }

    #[test]
    fn nicknames_are_validated_and_lowercased() {
        assert_eq!(validate_nickname(" Bob ").unwrap(), "bob");
        assert_eq!(validate_nickname("team-a_1.x").unwrap(), "team-a_1.x");
        for bad in ["", "bob@example.com", "bob,carol", "two words", "ünï", &"x".repeat(33)] {
            assert!(validate_nickname(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn display_names_allow_spaces_and_unicode() {
        assert_eq!(validate_display_name("  Arya Stark ").unwrap(), "Arya Stark");
        assert_eq!(validate_display_name("ആര്യ").unwrap(), "ആര്യ");
        for bad in ["", "   ", "Bob <x@y.z>", "a\"b", "line\nbreak", "esc\u{1b}[31m", &"x".repeat(41)] {
            assert!(validate_display_name(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn adding_and_updating_friends() {
        let mut settings = Settings::default();
        assert!(!add_friend(&mut settings, "Bob", "bob@example.com").unwrap());
        assert_eq!(settings.friends.get("bob").map(String::as_str), Some("bob@example.com"));
        assert!(add_friend(&mut settings, "bob", "robert@example.com").unwrap());
        assert_eq!(settings.friends.get("bob").map(String::as_str), Some("robert@example.com"));
    }

    #[test]
    fn friend_needs_a_valid_address_and_a_free_name() {
        let mut settings = settings_with_friends();
        assert!(add_friend(&mut settings, "dave", "dave").is_err());
        set_group(&mut settings, "team", "bob").unwrap();
        assert!(add_friend(&mut settings, "team", "team@example.com").is_err());
    }

    #[test]
    fn removing_a_friend_updates_groups() {
        let mut settings = settings_with_friends();
        set_group(&mut settings, "team", "bob,carol").unwrap();
        set_group(&mut settings, "solo", "bob").unwrap();
        assert_eq!(remove_friend(&mut settings, "BOB").as_deref(), Some("bob@example.com"));
        assert_eq!(settings.groups.get("team"), Some(&vec!["carol".to_owned()]));
        assert!(!settings.groups.contains_key("solo"), "empty group should be deleted");
        assert_eq!(remove_friend(&mut settings, "bob"), None);
    }

    #[test]
    fn groups_need_known_members_and_a_free_name() {
        let mut settings = settings_with_friends();
        assert!(!set_group(&mut settings, "Team", " bob , Carol ").unwrap());
        assert_eq!(settings.groups.get("team"), Some(&vec!["bob".to_owned(), "carol".to_owned()]));
        assert!(set_group(&mut settings, "team", "bob").unwrap());
        assert!(set_group(&mut settings, "other", "bob,dave").is_err(), "unknown member");
        assert!(set_group(&mut settings, "bob", "carol").is_err(), "name taken by a friend");
        assert!(set_group(&mut settings, "empty", " , ").is_err(), "no members");
        assert!(remove_group(&mut settings, "TEAM"));
        assert!(!remove_group(&mut settings, "team"));
    }

    #[test]
    fn resolves_addresses_nicknames_and_groups() {
        let mut settings = settings_with_friends();
        set_group(&mut settings, "team", "bob,carol").unwrap();

        let plain = resolve_recipients(&settings, "dave@example.com").unwrap();
        assert_eq!(plain, Recipients { addresses: vec!["dave+hermes@example.com".into()], group: None });

        let friend = resolve_recipients(&settings, "Bob").unwrap();
        assert_eq!(friend.addresses, vec!["bob+hermes@example.com".to_owned()]);

        let group = resolve_recipients(&settings, "team").unwrap();
        assert_eq!(group.addresses, vec!["bob+hermes@example.com".to_owned(), "carol+hermes@example.com".to_owned()]);
        assert_eq!(group.group.as_deref(), Some("team"));
    }

    #[test]
    fn comma_lists_are_merged_without_duplicates() {
        let mut settings = settings_with_friends();
        set_group(&mut settings, "team", "bob,carol").unwrap();
        let mixed = resolve_recipients(&settings, "bob, team,dave@example.com,BOB@example.com").unwrap();
        assert_eq!(
            mixed.addresses,
            vec![
                "bob+hermes@example.com".to_owned(),
                "carol+hermes@example.com".to_owned(),
                "dave+hermes@example.com".to_owned(),
            ]
        );
        assert_eq!(mixed.group, None, "a mixed list is not a named group");
    }

    #[test]
    fn unknown_names_point_to_hermes_add() {
        let error = resolve_recipients(&settings_with_friends(), "joel").unwrap_err().to_string();
        assert!(error.contains("hermes add joel"), "unexpected error: {error}");
        assert!(resolve_recipients(&Settings::default(), " , ").is_err());
    }

    #[test]
    fn friend_addresses_are_plain_sorted_and_unique() {
        let mut settings = settings_with_friends();
        add_friend(&mut settings, "bobby", "Bob+Work@Example.com").unwrap();
        assert_eq!(
            friend_addresses(&settings),
            vec!["bob@example.com".to_owned(), "carol@example.com".to_owned()]
        );
        assert!(friend_addresses(&Settings::default()).is_empty());
    }

    #[test]
    fn finds_nickname_for_plain_or_plus_address() {
        let settings = settings_with_friends();
        assert_eq!(nickname_for(&settings, "Bob@Example.com"), Some("bob"));
        assert_eq!(nickname_for(&settings, "bob+hermes@example.com"), Some("bob"));
        assert_eq!(nickname_for(&settings, "dave@example.com"), None);
    }

    #[test]
    fn hostile_addresses_are_not_saved() {
        let mut settings = Settings::default();
        for bad in [
            "a\u{0}b@example.com",
            "a\u{1b}[2J@example.com",
            "a\u{7}@example.com",
            "bob\u{202e}@example.com",
            "bob\u{200b}@example.com",
            "bob@example..com",
            "+tag@example.com",
            "x\" OR ALL FROM \"y@example.com",
            &format!("{}@example.com", "x".repeat(300)),
        ] {
            assert!(add_friend(&mut settings, "bob", bad).is_err(), "should reject {bad:?}");
            assert!(resolve_recipients(&settings, bad).is_err(), "should not send to {bad:?}");
        }
        assert!(settings.friends.is_empty());
    }

    #[test]
    fn one_bad_recipient_refuses_the_whole_list() {
        let settings = settings_with_friends();
        for spec in ["bob,nobody", "bob,x@", "nobody,carol", "bob,@", "bob;carol", "bob carol"] {
            assert!(resolve_recipients(&settings, spec).is_err(), "{spec:?}");
        }
        assert_eq!(resolve_recipients(&settings, ",,bob,,").unwrap().addresses.len(), 1, "empty entries are nothing");
    }

    #[test]
    fn a_group_naming_a_missing_friend_is_an_error() {
        let mut settings = settings_with_friends();
        settings.groups.insert("team".into(), vec!["bob".into(), "ghost".into()]);
        let error = resolve_recipients(&settings, "team").unwrap_err().to_string();
        assert!(error.contains("ghost"), "{error}");
    }

    #[test]
    fn a_friend_cannot_take_over_anothers_nickname() {
        let mut settings = settings_with_friends();
        set_group(&mut settings, "team", "bob,carol").unwrap();
        // Bob signs as Carol, as the group, and as Carol's address.
        let names =
            shown(&[("Carol", "bob@example.com"), ("TEAM", "bob@example.com"), ("carol@example.com", "bob@example.com")]);
        for spec in ["carol", "CAROL", "team", "bob,carol"] {
            assert!(resolve_recipients_with(&settings, spec, &names).is_err(), "{spec} is not guessed");
        }
        assert_eq!(
            resolve_recipients_with(&settings, "carol@example.com", &names).unwrap().addresses,
            vec!["carol+hermes@example.com".to_owned()],
            "an address always means itself"
        );
    }

    #[test]
    fn a_shared_name_stays_refused_in_a_list_and_after_repeats() {
        let names = shown(&[("Sam", "a@example.com"), ("Sam", "a+hermes@example.com")]);
        assert!(resolve_recipients_with(&Settings::default(), "sam", &names).is_ok(), "one person, two forms of the address");
        let mut two = names.clone();
        two.record("SAM", "b@example.com");
        two.record("sam", "a@example.com");
        for spec in ["sam", "bob@example.com,Sam"] {
            assert!(resolve_recipients_with(&Settings::default(), spec, &two).is_err(), "{spec}");
        }
    }
}
