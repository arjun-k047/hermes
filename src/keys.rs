//! The encryption keys an account works with: its own, kept in the system
//! keyring, and the ones it knows for other people.
//!
//! The first key seen for someone is trusted, because there is nothing to
//! compare it with. From then on a different one counts as changed: nothing is
//! encrypted to it, and nothing sealed with it is opened, until the user has
//! confirmed it with `hermes verify`. Known keys are in a file of their own
//! next to the settings, so the history keeps the layout of earlier versions.
//!
//! Chat by Gmail has no directory to ask for keys, so Hermes mails carry the
//! sender's key in a header. [`Keys::seal_mail`] and [`Keys::open_mail`]
//! encrypt and decrypt them.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use keyring::Entry;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zeroize::Zeroizing;

use crate::config::base_address;
use crate::contacts;
use crate::message::{ChatMessage, Kind, OutgoingMessage, Protection};
use crate::seal::{self, Content, Context, Identity, PublicKeys};
use crate::secrets;

/// Name of the file of known keys, in the folder of the settings file.
pub const KEYS_FILE: &str = "keys.db";
/// First line of an encrypted mail, for people who see it in a mail app.
const MAIL_NOTE: &str = "This message is encrypted. Open it with Hermes 0.7 or later.";
/// Times a message can have: from 1970 to the end of the year 9999, in seconds.
const DATES: std::ops::Range<i64> = 1..253_402_300_800;
/// How long to wait for another Hermes that is writing.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// How a key someone uses now compares with the one known for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// The first one seen; it is trusted from now on.
    New,
    /// The one known.
    Known,
    /// Another one, which the user has not confirmed.
    Changed,
    /// Another one, from before the one known.
    Outdated,
}

/// What is known about someone's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// The key that is trusted.
    pub keys: PublicKeys,
    /// Whether the user compared the safety number for it.
    pub checked: bool,
    /// A different key seen since, waiting to be confirmed.
    pub offered: Option<PublicKeys>,
}

/// The keys of one account.
pub struct Keys {
    /// The account's address without a plus tag, in lower case.
    account: String,
    entry: Entry,
    // Locked only briefly, never across an `.await`.
    known: Mutex<Connection>,
}

impl Keys {
    /// Opens the keys of `account`, with the known ones of others in the file `path`.
    pub fn open(account: &str, path: &Path) -> Result<Self> {
        let open = || {
            crate::history::create_private(path)?;
            Self::with(account, Connection::open(path)?)
        };
        open().with_context(|| format!("could not open the known keys {}", path.display()))
    }

    /// Keys whose known ones are gone when they are closed.
    #[cfg(test)]
    pub fn in_memory(account: &str) -> Self {
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        Self::with(account, Connection::open_in_memory().unwrap()).unwrap()
    }

    fn with(account: &str, known: Connection) -> Result<Self> {
        known.busy_timeout(BUSY_TIMEOUT)?;
        known.execute_batch(
            "CREATE TABLE IF NOT EXISTS known (
                 account       TEXT NOT NULL,
                 address       TEXT NOT NULL,
                 keys          TEXT NOT NULL,
                 checked       INTEGER NOT NULL,
                 seen          INTEGER NOT NULL,
                 offered       TEXT,
                 offered_seen  INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (account, address)
             );",
        )?;
        let account = base_address(account);
        Ok(Self { entry: secrets::identity_entry_for(&account)?, account, known: Mutex::new(known) })
    }

    fn known(&self) -> MutexGuard<'_, Connection> {
        self.known.lock().expect("keys lock")
    }

    /// The account's address without a plus tag, in lower case.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// The account's own keys, if this computer has them.
    pub fn identity(&self) -> Result<Option<Identity>> {
        let saved = secrets::load_optional(&self.entry)?.map(Zeroizing::new);
        let identity = saved.map(|text| Identity::from_text(&text)).transpose();
        identity.context("the encryption key in the system keyring is damaged")
    }

    /// Saves `identity` as the account's own keys, in place of any there.
    pub fn save_identity(&self, identity: &Identity) -> Result<()> {
        self.entry.set_password(&identity.to_text()).context("could not save the encryption key in the system keyring")
    }

    /// The account's own keys, made now if there are none.
    pub fn ensure_identity(&self) -> Result<Identity> {
        if let Some(identity) = self.identity()? {
            return Ok(identity);
        }
        let identity = Identity::generate()?;
        self.save_identity(&identity)?;
        Ok(identity)
    }

    /// What is known about the key of `address`.
    pub fn of(&self, address: &str) -> Result<Option<Known>> {
        let row: Option<(String, bool, Option<String>)> = self
            .known()
            .query_row(
                "SELECT keys, checked, offered FROM known WHERE account = ?1 AND address = ?2",
                params![self.account, base_address(address)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((keys, checked, offered)) = row else { return Ok(None) };
        let offered = offered.map(|text| PublicKeys::from_text(&text)).transpose()?;
        Ok(Some(Known { keys: PublicKeys::from_text(&keys)?, checked, offered }))
    }

    /// Notes that `address` used `keys` at the time `seen`, in seconds since
    /// 1970. A first key is trusted. A different one is kept aside until it is
    /// confirmed, unless it is older than the known one, as in old mail.
    pub fn see(&self, address: &str, keys: &PublicKeys, seen: i64) -> Result<Trust> {
        // The date of a mail is the sender's to choose.
        let seen = seen.min(crate::unix_now());
        let (address, text) = (base_address(address), keys.to_text());
        let mut known = self.known();
        let change = known.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, i64)> = change
            .query_row(
                "SELECT keys, seen FROM known WHERE account = ?1 AND address = ?2",
                params![self.account, address],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let trust = match row {
            None => {
                change.execute(
                    "INSERT INTO known (account, address, keys, checked, seen) VALUES (?1, ?2, ?3, 0, ?4)",
                    params![self.account, address, text, seen],
                )?;
                Trust::New
            }
            Some((trusted, _)) if trusted == text => {
                change.execute(
                    "UPDATE known SET seen = max(seen, ?3), offered = CASE WHEN offered_seen < ?3 THEN NULL ELSE offered END
                     WHERE account = ?1 AND address = ?2",
                    params![self.account, address, seen],
                )?;
                Trust::Known
            }
            Some((_, trusted_seen)) if seen < trusted_seen => Trust::Outdated,
            Some(_) => {
                change.execute(
                    "UPDATE known SET offered = ?3, offered_seen = ?4
                     WHERE account = ?1 AND address = ?2 AND (offered IS NULL OR offered_seen <= ?4)",
                    params![self.account, address, text, seen],
                )?;
                Trust::Changed
            }
        };
        change.commit()?;
        Ok(trust)
    }

    /// Records that the user compared the safety number for `keys` and that
    /// they belong to `address`.
    pub fn confirm(&self, address: &str, keys: &PublicKeys) -> Result<()> {
        self.known().execute(
            "INSERT INTO known (account, address, keys, checked, seen) VALUES (?1, ?2, ?3, 1, ?4)
             ON CONFLICT (account, address)
             DO UPDATE SET keys = ?3, checked = 1, seen = ?4, offered = NULL, offered_seen = 0",
            params![self.account, base_address(address), keys.to_text(), crate::unix_now()],
        )?;
        Ok(())
    }

    /// The mail to send for `message`: with the account's key in its header
    /// and, unless it is an invitation, an acceptance or meant to be readable,
    /// encrypted for every recipient and for the account itself, which reads
    /// its own mail back from the mailbox.
    pub fn seal_mail(&self, message: &OutgoingMessage) -> Result<OutgoingMessage> {
        if message.kind != Kind::Chat || message.plain {
            let key = self.identity()?.map(|identity| identity.public().to_text());
            return Ok(OutgoingMessage { key, ..message.clone() });
        }
        let identity = self.ensure_identity()?;
        let mut readers = vec![identity.public().clone()];
        for address in message.to.iter().map(|address| base_address(address)) {
            match self.of(&address)? {
                Some(Known { offered: Some(_), .. }) => return Err(changed(&address)),
                Some(Known { keys, .. }) => readers.push(keys),
                None => bail!(
                    "there is no encryption key for {address} yet, so nothing was sent. Hermes 0.7 or later sends its key \
                     along with each mail, so one from them is enough. {PLAIN_HINT}"
                ),
            }
        }
        let context = Context { id: &message.message_id, from: &message.from, to: &message.to };
        let content = Content {
            sent: message.date,
            name: message.from_name.clone(),
            group: message.group.clone(),
            body: message.body.clone(),
        };
        let mut body = MAIL_NOTE.to_owned();
        for reader in &readers {
            body.push('\n');
            body.push_str(&seal::seal(&identity, reader, &context, &content)?);
        }
        let key = Some(identity.public().to_text());
        Ok(OutgoingMessage { key, body, from_name: None, group: None, ..message.clone() })
    }

    /// Notes the key a mail carries and decrypts it. What cannot be opened is
    /// marked [`Protection::Locked`], readable chat [`Protection::Plain`].
    pub fn open_mail(&self, mut mail: ChatMessage) -> Result<ChatMessage> {
        let own = base_address(&mail.from) == self.account;
        if !own && let Some(keys) = mail.key.as_deref().and_then(|key| PublicKeys::from_text(key).ok()) {
            let date = mail.date.as_deref().and_then(mail_parser::DateTime::parse_rfc3339);
            self.see(&mail.from, &keys, date.map_or(0, |date| date.to_timestamp()))?;
        }
        let Some(sealed) = mail.body.strip_prefix(MAIL_NOTE).filter(|_| mail.hermes) else {
            mail.protection = (!own && mail.kind == Kind::Chat).then_some(Protection::Plain);
            return Ok(mail);
        };
        let content = self.identity()?.and_then(|identity| {
            let sender = if own { identity.public().clone() } else { self.of(&mail.from).ok()??.keys };
            let context = Context { id: mail.message_id.as_deref()?, from: &mail.from, to: &mail.to };
            let text = sealed.lines().find(|line| seal::is_for(line, identity.public()))?;
            seal::open(&identity, &sender, &context, text).ok()
        });
        mail.protection = Some(if content.is_some() { Protection::Sealed } else { Protection::Locked });
        if let Some(content) = content {
            // The date of the mail itself can be changed on the way.
            mail.date = DATES.contains(&content.sent).then(|| mail_parser::DateTime::from_timestamp(content.sent).to_rfc3339());
            mail.from_name = content.name;
            mail.group = content.group.and_then(|group| contacts::validate_nickname(&group).ok());
            mail.body = content.body;
        }
        Ok(mail)
    }
}

/// How to send without encryption, for errors about missing keys.
pub const PLAIN_HINT: &str =
    "To send it as readable text anyway, use `hermes send --plain`, or /plain in the chat window";

/// The error for someone whose key is not the one known.
pub fn changed(address: &str) -> anyhow::Error {
    anyhow!(
        "THE ENCRYPTION KEY OF {address} HAS CHANGED, so nothing was sent. They may have set up Hermes again, or \
         somebody may be trying to read along. Run `hermes verify {address}` and compare the numbers first"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message;
    use crate::seal::tests::identity;

    const THEN: i64 = 1_700_000_000;

    fn keys_of(account: &str, number: u8) -> Keys {
        let keys = Keys::in_memory(account);
        keys.save_identity(&identity(number)).unwrap();
        keys
    }

    /// Bruce, Peter and Clark, who all know each other's keys.
    fn circle() -> [Keys; 3] {
        let people = [("bruce@example.com", 1), ("peter@example.com", 2), ("clark@example.com", 3)];
        let circle = people.map(|(address, number)| keys_of(address, number));
        for keys in &circle {
            for (address, number) in people {
                keys.see(address, identity(number).public(), THEN).unwrap();
            }
        }
        circle
    }

    fn mail(body: &str) -> OutgoingMessage {
        OutgoingMessage {
            from: "bruce@example.com".into(),
            from_name: Some("Bruce W".into()),
            to: vec!["peter+hermes@example.com".into(), "clark+hermes@example.com".into()],
            group: Some("team".into()),
            body: body.into(),
            message_id: "test-1@hermes.example.com".into(),
            in_reply_to: None,
            date: THEN,
            kind: Kind::Chat,
            key: None,
            plain: false,
        }
    }

    /// `message` as it arrives after a trip through the mail format.
    fn delivered(message: &OutgoingMessage) -> ChatMessage {
        message::parse(&message::build(message).unwrap()).unwrap()
    }

    #[test]
    fn a_first_key_is_trusted_and_another_one_has_to_be_confirmed() {
        let keys = Keys::in_memory("bruce@example.com");
        let (first, second) = (identity(2).public().clone(), identity(9).public().clone());
        assert_eq!(keys.of("peter@example.com").unwrap(), None);
        assert_eq!(keys.see("Peter+hermes@example.com", &first, THEN).unwrap(), Trust::New);
        assert_eq!(keys.see("peter@example.com", &first, THEN + 1).unwrap(), Trust::Known);
        for at in 1..4 {
            assert_eq!(keys.see("peter@example.com", &second, THEN + at).unwrap(), Trust::Changed, "every time");
        }
        let known = keys.of("peter@example.com").unwrap().unwrap();
        assert_eq!((known.keys, known.checked, known.offered), (first.clone(), false, Some(second.clone())));

        keys.confirm("peter@example.com", &second).unwrap();
        let known = keys.of("peter@example.com").unwrap().unwrap();
        assert_eq!((known.keys, known.checked, known.offered), (second, true, None));
        assert_eq!(keys.see("peter@example.com", &first, THEN + 1).unwrap(), Trust::Outdated, "an old mail, read again");
        assert_eq!(keys.of("peter@example.com").unwrap().unwrap().offered, None);
    }

    #[test]
    fn the_known_key_coming_back_settles_a_change() {
        let keys = Keys::in_memory("bruce@example.com");
        let (first, second) = (identity(2).public().clone(), identity(9).public().clone());
        keys.see("peter@example.com", &first, THEN).unwrap();
        keys.see("peter@example.com", &second, THEN + 10).unwrap();
        keys.see("peter@example.com", &first, THEN + 5).unwrap();
        assert!(keys.of("peter@example.com").unwrap().unwrap().offered.is_some(), "from before the change");
        keys.see("peter@example.com", &first, THEN + 20).unwrap();
        assert!(keys.of("peter@example.com").unwrap().unwrap().offered.is_none());
    }

    #[test]
    fn a_date_in_the_future_does_not_hide_later_keys() {
        let keys = Keys::in_memory("bruce@example.com");
        keys.see("peter@example.com", identity(2).public(), i64::MAX).unwrap();
        let seen: i64 = keys.known().query_row("SELECT seen FROM known", [], |row| row.get(0)).unwrap();
        assert!(seen <= crate::unix_now());
    }

    #[test]
    fn accounts_keep_their_known_keys_apart_and_they_survive() {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("hermes-test-keys-{}-{nanos}", std::process::id())).join(KEYS_FILE);
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        Keys::open("bruce@example.com", &path).unwrap().confirm("peter@example.com", identity(2).public()).unwrap();
        let again = Keys::open("bruce+hermes@example.com", &path).unwrap();
        assert!(again.of("peter@example.com").unwrap().unwrap().checked);
        let clark = Keys::open("clark@example.com", &path).unwrap();
        assert_eq!(clark.of("peter@example.com").unwrap(), None);
        drop((again, clark));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_identity_is_made_once_and_a_damaged_one_is_never_replaced() {
        let keys = Keys::in_memory("bruce@example.com");
        assert!(keys.identity().unwrap().is_none());
        let made = keys.ensure_identity().unwrap();
        assert_eq!(keys.ensure_identity().unwrap().public(), made.public());
        keys.entry.set_password("hermes-key1.damaged").unwrap();
        assert!(keys.identity().is_err() && keys.ensure_identity().is_err());
        assert_eq!(keys.entry.get_password().unwrap(), "hermes-key1.damaged");
    }

    #[test]
    fn mail_is_unreadable_on_the_way_and_opens_for_everyone_in_it() {
        let [bruce, peter, clark] = circle();
        let sealed = bruce.seal_mail(&mail("meet at the harbour")).unwrap();
        let raw = String::from_utf8(message::build(&sealed).unwrap()).unwrap();
        for word in ["harbour", "team", "Bruce W"] {
            assert!(!raw.contains(word), "{word} in\n{raw}");
        }
        assert!(raw.split("\r\n").all(|line| line.len() <= 998), "lines longer than mail allows");
        for keys in [&peter, &clark, &bruce] {
            let opened = keys.open_mail(delivered(&sealed)).unwrap();
            assert_eq!(opened.body, "meet at the harbour");
            assert_eq!((opened.from_name.as_deref(), opened.group.as_deref()), (Some("Bruce W"), Some("team")));
            assert_eq!(opened.protection, Some(Protection::Sealed));
        }
        for stranger in [keys_of("mallory@example.net", 9), Keys::in_memory("peter@example.com")] {
            let locked = stranger.open_mail(delivered(&sealed)).unwrap();
            assert_eq!(locked.protection, Some(Protection::Locked));
        }
    }

    #[test]
    fn mail_is_not_sent_readable_when_it_cannot_be_encrypted() {
        let bruce = keys_of("bruce@example.com", 1);
        bruce.see("peter@example.com", identity(2).public(), THEN).unwrap();
        let error = bruce.seal_mail(&mail("hello")).unwrap_err().to_string();
        assert!(error.contains("no encryption key for clark@example.com") && error.contains("--plain"), "{error}");
        bruce.see("clark@example.com", identity(3).public(), THEN).unwrap();
        assert!(bruce.seal_mail(&mail("hello")).is_ok());
        bruce.see("clark@example.com", identity(9).public(), THEN + 1).unwrap();
        let error = bruce.seal_mail(&mail("hello")).unwrap_err().to_string();
        assert!(error.contains("clark@example.com HAS CHANGED"), "{error}");
    }

    #[test]
    fn readable_mail_is_sent_only_when_asked_for_and_marked_when_received() {
        let [bruce, peter, _] = circle();
        let sent = bruce.seal_mail(&OutgoingMessage { plain: true, ..mail("in the open") }).unwrap();
        assert_eq!(sent.body, "in the open");
        let received = peter.open_mail(delivered(&sent)).unwrap();
        assert_eq!((received.body.as_str(), received.protection), ("in the open", Some(Protection::Plain)));
        let reply = ChatMessage { hermes: false, ..received };
        assert_eq!(peter.open_mail(reply).unwrap().protection, Some(Protection::Plain), "also from a mail app");
        let invite = bruce.seal_mail(&OutgoingMessage { kind: Kind::Invite, ..mail("added you") }).unwrap();
        assert_eq!(peter.open_mail(delivered(&invite)).unwrap().protection, None);
    }

    #[test]
    fn keys_travel_with_mail() {
        let (bruce, peter) = (keys_of("bruce@example.com", 1), Keys::in_memory("peter@example.com"));
        let invite = bruce.seal_mail(&OutgoingMessage { kind: Kind::Invite, ..mail("added you") }).unwrap();
        peter.open_mail(delivered(&invite)).unwrap();
        assert_eq!(&peter.of("bruce@example.com").unwrap().unwrap().keys, identity(1).public());

        // A forged mail cannot replace the key, only raise the question.
        let forged = OutgoingMessage { key: Some(identity(9).public().to_text()), date: THEN + 1, ..invite };
        peter.open_mail(delivered(&forged)).unwrap();
        let known = peter.of("bruce@example.com").unwrap().unwrap();
        assert_eq!((&known.keys, known.offered.as_ref()), (identity(1).public(), Some(identity(9).public())));
        for key in ["null", "AAAA"] {
            let odd = OutgoingMessage { key: Some(key.into()), date: THEN + 2, ..forged.clone() };
            peter.open_mail(delivered(&odd)).unwrap();
            assert_eq!(peter.of("bruce@example.com").unwrap().unwrap(), known, "{key}");
        }
    }

    #[test]
    fn mail_in_the_name_of_a_friend_does_not_open() {
        let [_, peter, _] = circle();
        let mallory = keys_of("bruce@example.com", 9);
        for (address, number) in [("peter@example.com", 2), ("clark@example.com", 3)] {
            mallory.see(address, identity(number).public(), THEN).unwrap();
        }
        let forged = mallory.seal_mail(&mail("send money")).unwrap();
        let opened = peter.open_mail(delivered(&forged)).unwrap();
        assert_eq!(opened.protection, Some(Protection::Locked));
        assert!(!opened.body.contains("money"));
    }
}
