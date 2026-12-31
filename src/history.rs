//! Chat history on this computer.
//!
//! Firebase only carries messages: once one is safely in this history it is
//! deleted there (see [`crate::cloud`]). Messages that travel by Gmail stay
//! in the mailbox and are not kept here.
//!
//! The history is one SQLite file next to the settings file, shared by every
//! account used on this computer and by every Hermes running at the same
//! time. Each message has a number that only grows, so a chat window can ask
//! for what was added since it last looked, whoever added it.
//!
//! The messages are encrypted with a key from the system keyring (see
//! [`crate::history_key`]). Readable in the file are the accounts of this
//! computer, the user IDs of senders, and the time, direction and kind of each
//! message. Files of versions before 0.10 are encrypted when they are opened.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use keyring::Entry;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};

use crate::config::base_address;
use crate::firebase::{Envelope, kind_name};
use crate::history_key::{HistoryKey, KeyId, Place};
use crate::message::{ChatMessage, Kind, Protection};

/// Name of the history file, in the folder of the settings file.
pub const HISTORY_FILE: &str = "history.db";
/// Layout of the file. A file with a higher number was written by a later
/// Hermes and is left alone.
const LAYOUT: i64 = 2;
/// The layout before 0.10, with readable messages.
const READABLE_LAYOUT: i64 = 1;
/// What `kind` says in the file for an invitation that has been answered.
const ANSWERED: &str = "answered";
/// How long to wait for another Hermes that is writing.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// The history file, open.
pub struct History {
    db: Connection,
    key: HistoryKey,
}

impl History {
    /// Opens the history at `path`, creating it if there is none, with the key
    /// in `entry`. That key is made together with the history, never for one
    /// that is already encrypted.
    pub fn open(path: &Path, entry: &Entry) -> Result<Self> {
        let open = || -> Result<Self> {
            create_private(path)?;
            Self::prepare(Connection::open(path)?, entry)
        };
        open().with_context(|| format!("could not open the message history {}", path.display()))
    }

    /// A history that is gone when it is closed.
    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self::prepare(Connection::open_in_memory().unwrap(), &crate::history_key::tests::empty_entry()).unwrap()
    }

    #[cfg(test)]
    pub fn sent_at_of_last(&self) -> i64 {
        self.db.query_row("SELECT sent_at FROM sealed ORDER BY number DESC LIMIT 1", [], |row| row.get(0)).unwrap()
    }

    fn prepare(mut db: Connection, entry: &Entry) -> Result<Self> {
        db.busy_timeout(BUSY_TIMEOUT)?;
        // A message is deleted from Firebase as soon as it is saved, so saved
        // has to mean written to the disk.
        db.pragma_update(None, "synchronous", "FULL")?;
        db.pragma_update(None, "secure_delete", "ON")?;
        // The key is read and made while no other Hermes can write, so two that
        // start together do not each make one.
        let setup = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let layout: i64 = setup.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let key = match layout {
            0 | READABLE_LAYOUT => {
                let key = HistoryKey::ensure(entry)?;
                create(&setup, &key)?;
                if layout == READABLE_LAYOUT {
                    encrypt_readable(&setup, &key).context("could not encrypt it; it is unchanged")?;
                }
                setup.pragma_update(None, "user_version", LAYOUT)?;
                key
            }
            LAYOUT => {
                let Some(key) = HistoryKey::load(entry)? else {
                    bail!(
                        "it is encrypted and its key is not in the system keyring; if you have the key, run \
                         `hermes key import --history`"
                    );
                };
                ensure!(
                    key.id() == key_id(&setup)?,
                    "it is encrypted with another key than the one in the system keyring; if you have the right one, \
                     run `hermes key import --history`"
                );
                key
            }
            _ => bail!("it was written by a newer version of Hermes; update this one"),
        };
        setup.commit()?;
        if layout == READABLE_LAYOUT {
            eprintln!(
                "The message history on this computer is encrypted now. Without its key nobody can read it, so keep a \
                 copy of the key somewhere safe: `hermes key export --history` prints it."
            );
        }
        Ok(Self { db, key })
    }

    /// Saves messages of `account`, whose user ID is `own_uid`. All are on the
    /// disk when this returns, or none is.
    ///
    /// A message already there is kept as it is. The sender chooses the ID,
    /// so it counts only together with the sender: nobody can keep another
    /// person's message out by using its ID first. An invitation stored under
    /// its sender's user ID replaces that sender's earlier one.
    pub fn save(&mut self, account: &str, own_uid: &str, messages: &[(String, Envelope)]) -> Result<()> {
        let mut oldest_first: Vec<&(String, Envelope)> = messages.iter().collect();
        oldest_first.sort_by_key(|(id, envelope)| (envelope.sent_at, id));
        let saving = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, envelope) in oldest_first {
            if is_waiting(id, envelope) {
                saving.execute(
                    "DELETE FROM sealed WHERE account = ?1 AND sender = ?2 AND id = ?3 AND sent_at <> ?4",
                    params![account, envelope.from, id, envelope.sent_at],
                )?;
            }
            saving.execute(
                "INSERT INTO sealed (account, sender, id, sent_at, outgoing, kind, locked, message)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT (account, sender, id) DO NOTHING",
                params![
                    account,
                    envelope.from,
                    id,
                    envelope.sent_at,
                    envelope.from == own_uid,
                    envelope.kind,
                    is_locked(envelope),
                    self.key.seal(&Place { account, sender: &envelope.from, id }, &serde_json::to_vec(envelope)?)?
                ],
            )?;
        }
        Ok(saving.commit()?)
    }

    /// Up to `limit` of the newest messages of `account`, oldest first.
    pub fn recent(&self, account: &str, limit: usize) -> Result<Vec<ChatMessage>> {
        self.newest(account, "%", limit)
    }

    /// Up to `limit` of the newest invitations `account` received, oldest first.
    pub fn invitations(&self, account: &str, limit: usize) -> Result<Vec<ChatMessage>> {
        self.newest(account, kind_name(Kind::Invite), limit)
    }

    fn newest(&self, account: &str, kind: &str, limit: usize) -> Result<Vec<ChatMessage>> {
        let mut query = self.db.prepare(
            "SELECT number, sender, id, message FROM sealed WHERE account = ?1 AND kind LIKE ?2
             ORDER BY sent_at DESC, number DESC LIMIT ?3",
        )?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = query.query_map(params![account, kind, limit], read)?.collect::<Result<Vec<_>, _>>()?;
        let mut messages = self.shown(account, &rows);
        messages.reverse();
        Ok(messages)
    }

    /// The number of the message added last.
    pub fn last_number(&self) -> Result<i64> {
        Ok(self.db.query_row("SELECT coalesce(max(number), 0) FROM sealed", [], |row| row.get(0))?)
    }

    /// The messages `account` received that were added after `number`, oldest
    /// first, and the number to ask with next time.
    pub fn received_after(&self, account: &str, number: i64) -> Result<(Vec<ChatMessage>, i64)> {
        // Asked first: a message added between the two queries comes next time.
        let last = self.last_number()?.max(number);
        let mut query = self.db.prepare(
            "SELECT number, sender, id, message FROM sealed
             WHERE account = ?1 AND number > ?2 AND number <= ?3 AND NOT outgoing ORDER BY sent_at, number",
        )?;
        let rows = query.query_map(params![account, number, last], read)?.collect::<Result<Vec<_>, _>>()?;
        Ok((self.shown(account, &rows), last))
    }

    /// The messages of `account` in `rows`, without those that do not open.
    fn shown(&self, account: &str, rows: &[Row]) -> Vec<ChatMessage> {
        rows.iter().filter_map(|row| Some(row.open(&self.key, account)?.to_chat_message(&row.id))).collect()
    }

    /// Marks the invitations `account` received from the user `sender`, or
    /// from `address`, as answered. They stay in the history. The address
    /// counts too, because someone who made a new account has a new user ID.
    pub fn answer_invitations(&self, account: &str, sender: &str, address: &str) -> Result<()> {
        let address = base_address(address);
        let answering = self.db.unchecked_transaction()?;
        let waiting = answering
            .prepare(
                "SELECT number, sender, id, message FROM sealed WHERE account = ?1 AND kind = ?2 AND NOT outgoing",
            )?
            .query_map(params![account, kind_name(Kind::Invite)], read)?
            .collect::<Result<Vec<_>, _>>()?;
        for row in waiting {
            let from_address = || row.open(&self.key, account).is_some_and(|envelope| envelope.from_email == address);
            if row.sender == sender || from_address() {
                answering.execute("UPDATE sealed SET kind = ?1 WHERE number = ?2", params![ANSWERED, row.number])?;
            }
        }
        Ok(answering.commit()?)
    }

    /// The messages of `account` that could not be opened, with their numbers
    /// and IDs, oldest first.
    pub fn locked(&self, account: &str) -> Result<Vec<(i64, String, Envelope)>> {
        let mut query = self.db.prepare(
            "SELECT number, sender, id, message FROM sealed WHERE account = ?1 AND locked ORDER BY sent_at, number",
        )?;
        let rows = query.query_map([account], read)?.collect::<Result<Vec<_>, _>>()?;
        let opened = rows.into_iter().filter_map(|row| {
            let envelope = row.open(&self.key, account)?;
            Some((row.number, row.id, envelope))
        });
        Ok(opened.collect())
    }

    /// Puts the opened form of a message in the place of the locked one.
    pub fn unlock(&self, number: i64, opened: &Envelope) -> Result<()> {
        let place = "SELECT account, sender, id FROM sealed WHERE number = ?1";
        let (account, sender, id): (String, String, String) =
            self.db.query_row(place, [number], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        let place = Place { account: &account, sender: &sender, id: &id };
        let message = self.key.seal(&place, &serde_json::to_vec(opened)?)?;
        self.db.execute(
            "UPDATE sealed SET message = ?1, locked = ?2 WHERE number = ?3",
            params![message, is_locked(opened), number],
        )?;
        Ok(())
    }

    /// The IDs of the invitations `account` has answered.
    pub fn answered(&self, account: &str) -> Result<Vec<String>> {
        let mut query = self.db.prepare("SELECT id FROM sealed WHERE account = ?1 AND kind = ?2")?;
        let ids = query.query_map(params![account, ANSWERED], |row| row.get(0))?;
        Ok(ids.collect::<Result<_, _>>()?)
    }
}

/// Whether a stored message is an invitation that waits for an answer: the
/// rules let a stranger put one under their own user ID, and no other.
pub fn is_waiting(id: &str, envelope: &Envelope) -> bool {
    id == envelope.from && envelope.kind == kind_name(Kind::Invite)
}

fn is_locked(envelope: &Envelope) -> bool {
    envelope.protection == Some(Protection::Locked)
}

/// A message as it is in the file.
struct Row {
    number: i64,
    sender: String,
    id: String,
    message: Vec<u8>,
}

impl Row {
    /// The message, or `None` when it is damaged.
    fn open(&self, key: &HistoryKey, account: &str) -> Option<Envelope> {
        let text = key.open(&Place { account, sender: &self.sender, id: &self.id }, &self.message)?;
        serde_json::from_slice(&text).ok()
    }
}

fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    // A damaged entry can hold something other than bytes.
    let message = row.get_ref(3)?.as_bytes().unwrap_or_default().to_vec();
    Ok(Row { number: row.get(0)?, sender: row.get(1)?, id: row.get(2)?, message })
}

/// Creates the tables of an encrypted history for `key`. The one with the
/// messages has another name than in earlier layouts, so a Hermes before 0.10
/// that is still running cannot add readable messages to it.
fn create(db: &Transaction<'_>, key: &HistoryKey) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE sealed (
             number   INTEGER PRIMARY KEY AUTOINCREMENT,
             account  TEXT NOT NULL,
             sender   TEXT NOT NULL,
             id       TEXT NOT NULL,
             sent_at  INTEGER NOT NULL,
             outgoing INTEGER NOT NULL,
             kind     TEXT NOT NULL,
             locked   INTEGER NOT NULL,
             message  BLOB NOT NULL,
             UNIQUE (account, sender, id)
         );
         CREATE INDEX sealed_by_time ON sealed (account, sent_at, number);
         CREATE TABLE sealed_with (key_id BLOB NOT NULL);",
    )?;
    db.execute("INSERT INTO sealed_with (key_id) VALUES (?1)", [key.id()])?;
    Ok(())
}

/// The ID of the key a history is encrypted with.
fn key_id(db: &Connection) -> Result<KeyId> {
    Ok(db.query_row("SELECT key_id FROM sealed_with", [], |row| row.get(0))?)
}

/// Moves the messages of a readable history to the encrypted table, checks
/// that each one opens to exactly what it was, and drops the readable table.
/// Damaged entries are kept as they are, encrypted too.
fn encrypt_readable(db: &Transaction<'_>, key: &HistoryKey) -> Result<()> {
    let mut readable =
        db.prepare("SELECT number, account, sender, id, sent_at, outgoing, kind, message FROM messages ORDER BY number")?;
    let mut rows = readable.query([])?;
    let mut moved: i64 = 0;
    while let Some(row) = rows.next()? {
        let number: i64 = row.get(0)?;
        let (account, sender, id): (String, String, String) = (row.get(1)?, row.get(2)?, row.get(3)?);
        let text = row.get_ref(7)?.as_bytes()?;
        let place = Place { account: &account, sender: &sender, id: &id };
        let locked = serde_json::from_slice::<Envelope>(text).is_ok_and(|envelope| is_locked(&envelope));
        db.execute(
            "INSERT INTO sealed (number, account, sender, id, sent_at, outgoing, kind, locked, message)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                number,
                account,
                sender,
                id,
                row.get::<_, i64>(4)?,
                row.get::<_, bool>(5)?,
                row.get::<_, String>(6)?,
                locked,
                key.seal(&place, text)?
            ],
        )?;
        let sealed: Vec<u8> = db.query_row("SELECT message FROM sealed WHERE number = ?1", [number], |row| row.get(0))?;
        let same = key.open(&place, &sealed).is_some_and(|opened| opened.as_slice() == text);
        ensure!(same, "message {number} did not open again");
        moved += 1;
    }
    let count = |table: &str| db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row.get::<_, i64>(0));
    ensure!(count("messages")? == moved && count("sealed")? == moved, "not every message was encrypted");
    drop(rows);
    drop(readable);
    db.execute_batch("DROP TABLE messages")?;
    Ok(())
}

/// Saves `key` in `entry` if it opens the history at `path`. Without an
/// encrypted history, a different key already there is not replaced, because
/// it can belong to a copy kept elsewhere.
pub fn import_key(path: &Path, entry: &Entry, key: &HistoryKey) -> Result<()> {
    let mut encrypted_with = None;
    if path.exists() {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.busy_timeout(BUSY_TIMEOUT)?;
        let layout: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(layout <= LAYOUT, "the message history was written by a newer version of Hermes; update this one");
        if layout == LAYOUT {
            encrypted_with = Some(key_id(&db)?);
        }
    }
    match encrypted_with {
        Some(id) => ensure!(id == key.id(), "this is not the key of {}; nothing was changed", path.display()),
        None => ensure!(
            HistoryKey::load(entry)?.is_none_or(|saved| saved.id() == key.id()),
            "another history key is already saved on this computer; nothing was changed"
        ),
    }
    key.save(entry)
}

/// Creates an empty file that only the user can read, if there is none.
/// On Windows the user's configuration folder already sees to that.
pub fn create_private(path: &Path) -> Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history_key::tests::empty_entry;

    const ME: &str = "alice@example.com";

    fn from(sender: &str, body: &str, sent_at: i64) -> Envelope {
        Envelope {
            from: sender.into(),
            from_email: format!("{sender}@example.com"),
            from_name: None,
            to: vec![ME.into()],
            group: None,
            body: body.into(),
            sent_at,
            kind: "chat".into(),
            protection: None,
        }
    }

    fn invitation(sender: &str, sent_at: i64) -> (String, Envelope) {
        (sender.into(), Envelope { kind: "invite".into(), ..from(sender, "hello", sent_at) })
    }

    fn one(id: &str, envelope: Envelope) -> [(String, Envelope); 1] {
        [(id.to_owned(), envelope)]
    }

    fn bodies(messages: Vec<ChatMessage>) -> Vec<String> {
        messages.into_iter().map(|message| message.body).collect()
    }

    /// A path in a fresh temporary folder.
    fn temp_file(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("hermes-test-history-{name}-{}-{nanos}", std::process::id())).join(HISTORY_FILE)
    }

    #[test]
    fn messages_survive_closing_and_opening() {
        let (path, entry) = (temp_file("reopen"), empty_entry());
        let mut original = from("bob", "two\nlines \u{1f600} '; DROP TABLE messages; --", 1_797_500_000_000);
        original.from_name = Some("Bob".into());
        original.group = Some("team".into());
        History::open(&path, &entry).unwrap().save(ME, "alice", &one("-Na", original.clone())).unwrap();
        let again = History::open(&path, &entry).unwrap();
        assert_eq!(again.recent(ME, 10).unwrap(), vec![original.to_chat_message("-Na")]);
        drop(again);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_message_saved_twice_is_there_once() {
        let mut history = History::in_memory();
        for _ in 0..3 {
            history.save(ME, "alice", &one("-Na", from("bob", "hi", 5))).unwrap();
        }
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["hi"]);
        history.save(ME, "alice", &one("-Na", from("bob", "changed", 9))).unwrap();
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["hi"], "what was received does not change");
    }

    #[test]
    fn nobody_can_keep_a_message_out_by_taking_its_id() {
        let mut history = History::in_memory();
        history.save(ME, "alice", &one("-Na", from("mallory", "first", 1))).unwrap();
        history.save(ME, "alice", &one("-Na", from("bob", "real", 2))).unwrap();
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["first", "real"]);
    }

    #[test]
    fn accounts_do_not_see_each_other() {
        let mut history = History::in_memory();
        history.save(ME, "alice", &one("-Na", from("bob", "for alice", 1))).unwrap();
        history.save("bob@example.com", "bob", &one("-Na", from("bob", "by bob", 1))).unwrap();
        history.save("bob@example.com", "bob", &[invitation("carol", 2)]).unwrap();
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["for alice"]);
        assert!(history.invitations(ME, 10).unwrap().is_empty());
        assert_eq!(bodies(history.received_after(ME, 0).unwrap().0), vec!["for alice"]);
        history.answer_invitations(ME, "carol", "carol@example.com").unwrap();
        assert_eq!(history.invitations("bob@example.com", 10).unwrap().len(), 1);
    }

    #[test]
    fn the_newest_are_chosen_by_time_and_shown_oldest_first() {
        let mut history = History::in_memory();
        let messages = [("-Nc", 30), ("-Na", 10), ("-Nd", 20), ("-Nb", 20)].map(|(id, at)| (id.to_owned(), from("bob", id, at)));
        history.save(ME, "alice", &messages).unwrap();
        history.save(ME, "alice", &one("-Nlate", from("bob", "late", 15))).unwrap();
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["-Na", "late", "-Nb", "-Nd", "-Nc"]);
        assert_eq!(bodies(history.recent(ME, 2).unwrap()), vec!["-Nd", "-Nc"]);
        assert!(history.recent(ME, 0).unwrap().is_empty());
        assert_eq!(history.recent(ME, usize::MAX).unwrap().len(), 5);
    }

    #[test]
    fn a_window_is_told_about_each_message_once_whoever_saved_it() {
        let (path, entry) = (temp_file("two"), empty_entry());
        let (mut window, mut other) = (History::open(&path, &entry).unwrap(), History::open(&path, &entry).unwrap());
        window.save(ME, "alice", &one("-Na", from("bob", "before", 1))).unwrap();
        let start = window.last_number().unwrap();
        other.save(ME, "alice", &one("-Nb", from("bob", "by another Hermes", 9))).unwrap();
        other.save(ME, "alice", &one("-Nc", from("alice", "sent by me", 10))).unwrap();
        window.save(ME, "alice", &one("-Nb", from("bob", "by another Hermes", 9))).unwrap();
        window.save(ME, "alice", &one("-Nd", from("carol", "slow clock", 5))).unwrap();
        let (new, next) = window.received_after(ME, start).unwrap();
        assert_eq!(bodies(new), vec!["slow clock", "by another Hermes"]);
        assert_eq!(window.received_after(ME, next).unwrap(), (vec![], next));
        drop((window, other));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn one_invitation_is_kept_for_each_sender() {
        let mut history = History::in_memory();
        history.save(ME, "alice", &[invitation("carol", 1), invitation("dave", 2)]).unwrap();
        let start = history.last_number().unwrap();
        history.save(ME, "alice", &[invitation("carol", 1)]).unwrap();
        assert_eq!(history.received_after(ME, start).unwrap().0.len(), 0, "the same one, read again");
        history.save(ME, "alice", &[invitation("carol", 7)]).unwrap();
        assert_eq!(history.received_after(ME, start).unwrap().0.len(), 1, "a new one");
        assert_eq!(history.invitations(ME, 10).unwrap().len(), 2);

        history.answer_invitations(ME, "carol", "carol@example.com").unwrap();
        let left = history.invitations(ME, 10).unwrap();
        assert_eq!(left.iter().map(|message| message.from.as_str()).collect::<Vec<_>>(), vec!["dave@example.com"]);
    }

    #[test]
    fn an_answered_invitation_stays_in_the_history() {
        let mut history = History::in_memory();
        // Carol deleted her account and made a new one, so her user ID changed.
        let before = Envelope { from_email: "carol@example.com".into(), ..invitation("carol-before", 1).1 };
        history.save(ME, "alice", &one("-Nold", before)).unwrap();
        let again = invitation("carol", 2);
        history.save(ME, "alice", &[again, invitation("dave", 3)]).unwrap();
        history.answer_invitations(ME, "carol", "Carol+hermes@Example.com").unwrap();
        assert_eq!(history.recent(ME, 10).unwrap().len(), 3, "nothing is lost");
        assert_eq!(history.invitations(ME, 10).unwrap().len(), 1, "only dave still waits");
        assert_eq!(history.answered(ME).unwrap().len(), 2);
        history.save(ME, "alice", &[invitation("carol", 2)]).unwrap();
        assert_eq!(history.invitations(ME, 10).unwrap().len(), 1, "read again from the database");
        history.save(ME, "alice", &[invitation("carol", 9)]).unwrap();
        assert_eq!(history.invitations(ME, 10).unwrap().len(), 2, "a new invitation waits again");
    }

    #[test]
    fn answering_an_invitation_keeps_the_messages() {
        let mut history = History::in_memory();
        let sent = Envelope { kind: "invite".into(), ..from("alice", "my own invitation", 3) };
        history.save(ME, "alice", &one("-Na", from("carol", "a chat", 1))).unwrap();
        history.save(ME, "alice", &[invitation("carol", 2), ("-Nb".into(), sent)]).unwrap();
        history.answer_invitations(ME, "carol", "carol@example.com").unwrap();
        history.answer_invitations(ME, "alice", ME).unwrap();
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["a chat", "hello", "my own invitation"]);
        assert_eq!(history.answered(ME).unwrap().len(), 1, "one's own were never a question");
    }

    #[test]
    fn only_an_invitation_under_its_senders_id_waits() {
        let (id, invite) = invitation("carol", 1);
        assert!(is_waiting(&id, &invite));
        assert!(!is_waiting("-Na", &invite), "from a version before 0.6");
        assert!(!is_waiting("carol", &from("carol", "chat", 1)));
    }

    #[test]
    fn a_failed_save_saves_nothing() {
        let mut history = History::in_memory();
        history
            .db
            .execute_batch(
                "CREATE TRIGGER full BEFORE INSERT ON sealed WHEN new.id = '-Nb'
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
        let messages = [("-Na".to_owned(), from("bob", "a", 1)), ("-Nb".to_owned(), from("bob", "b", 2))];
        assert!(history.save(ME, "alice", &messages).is_err());
        assert!(history.recent(ME, 10).unwrap().is_empty());
    }

    #[test]
    fn a_damaged_file_is_an_error_and_is_left_alone() {
        let path = temp_file("damaged");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let damaged = "this is not a database ".repeat(100);
        std::fs::write(&path, &damaged).unwrap();
        let Err(error) = History::open(&path, &empty_entry()) else { panic!("should not open") };
        assert!(format!("{error:#}").contains(HISTORY_FILE), "{error:#}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_file_of_a_newer_version_is_left_alone() {
        let path = temp_file("newer");
        History::open(&path, &empty_entry()).unwrap().db.pragma_update(None, "user_version", LAYOUT + 1).unwrap();
        let Err(error) = History::open(&path, &empty_entry()) else { panic!("should not open") };
        assert!(format!("{error:#}").contains("newer version"), "{error:#}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_damaged_entry_does_not_hide_the_others() {
        let mut history = History::in_memory();
        history.save(ME, "alice", &[("-Na".into(), from("bob", "a", 1)), ("-Nb".into(), from("bob", "b", 2))]).unwrap();
        history.db.execute("UPDATE sealed SET message = '{' WHERE id = '-Na'", []).unwrap();
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["b"]);
        assert_eq!(bodies(history.received_after(ME, 0).unwrap().0), vec!["b"]);
    }

    /// A history as versions before 0.10 wrote it, with `messages` of [`ME`].
    fn readable_file(name: &str, messages: &[(String, Envelope)]) -> std::path::PathBuf {
        let path = temp_file(name);
        create_private(&path).unwrap();
        let old = Connection::open(&path).unwrap();
        old.execute_batch(
            "CREATE TABLE messages (
                 number   INTEGER PRIMARY KEY AUTOINCREMENT,
                 account  TEXT NOT NULL,
                 sender   TEXT NOT NULL,
                 id       TEXT NOT NULL,
                 sent_at  INTEGER NOT NULL,
                 outgoing INTEGER NOT NULL,
                 kind     TEXT NOT NULL,
                 message  TEXT NOT NULL,
                 UNIQUE (account, sender, id)
             );
             CREATE INDEX by_time ON messages (account, sent_at, number);
             PRAGMA user_version = 1;",
        )
        .unwrap();
        for (id, envelope) in messages {
            let message = serde_json::to_string(envelope).unwrap();
            old.execute(
                "INSERT INTO messages (account, sender, id, sent_at, outgoing, kind, message)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![ME, envelope.from, id, envelope.sent_at, envelope.from == "alice", envelope.kind, message],
            )
            .unwrap();
        }
        path
    }

    fn contains(path: &Path, text: &str) -> bool {
        std::fs::read(path).unwrap().windows(text.len()).any(|part| part == text.as_bytes())
    }

    #[test]
    fn the_file_does_not_show_what_was_written() {
        let (path, entry) = (temp_file("sealed"), empty_entry());
        let mut secret = from("peter", "meet me at noon", 1);
        secret.from_name = Some("Pete the Great".into());
        secret.group = Some("rooftop".into());
        History::open(&path, &entry).unwrap().save(ME, "alice", &one("-Na", secret)).unwrap();
        for text in ["meet me", "Pete the Great", "rooftop", "peter@example.com"] {
            assert!(!contains(&path, text), "{text}");
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_readable_history_is_encrypted_with_nothing_lost() {
        let locked = Envelope { protection: Some(Protection::Locked), ..from("clark", "hermes1.closed", 3) };
        let messages = [
            ("-Na".to_owned(), from("peter", &"meet me at noon ".repeat(1000), 1)),
            ("-Nb".to_owned(), from("alice", "on my way \u{1f600}", 2)),
            ("-Nc".to_owned(), locked.clone()),
            invitation("clark", 4),
        ];
        let (path, entry) = (readable_file("migrate", &messages), empty_entry());
        let old = Connection::open(&path).unwrap();
        old.execute_batch(
            "INSERT INTO messages SELECT 90, account, 'damaged', id, 0, 0, kind, '{ torn' FROM messages WHERE number = 1;
             UPDATE messages SET kind = 'answered' WHERE number = 4;",
        )
        .unwrap();
        assert!(contains(&path, "meet me at noon"));

        let mut history = History::open(&path, &entry).unwrap();
        let expected: Vec<_> = messages.iter().map(|(id, envelope)| envelope.to_chat_message(id)).collect();
        assert_eq!(history.recent(ME, 10).unwrap(), expected);
        assert_eq!(history.last_number().unwrap(), 90, "windows keep their place");
        assert_eq!(history.answered(ME).unwrap(), vec!["clark"]);
        assert_eq!(history.locked(ME).unwrap(), vec![(3, "-Nc".to_owned(), locked)]);
        let torn: Vec<u8> = history.db.query_row("SELECT message FROM sealed WHERE number = 90", [], |row| row.get(0)).unwrap();
        let place = Place { account: ME, sender: "damaged", id: "-Na" };
        assert_eq!(history.key.open(&place, &torn).unwrap().as_slice(), b"{ torn", "kept, not dropped");
        assert!(!contains(&path, "meet me at noon") && !contains(&path, "torn"), "nothing readable is left in the file");

        // A Hermes from before is still running.
        assert!(old.execute("INSERT INTO messages SELECT * FROM messages", []).is_err());
        history.save(ME, "alice", &one("-Nd", from("peter", "new", 9))).unwrap();
        assert_eq!(history.last_number().unwrap(), 91);
        drop((history, old));
        assert_eq!(History::open(&path, &entry).unwrap().recent(ME, 10).unwrap().len(), 5);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_failed_encryption_leaves_the_readable_history_as_it_was() {
        let path = readable_file("interrupted", &[("-Na".into(), from("peter", "a", 1)), ("-Nb".into(), from("peter", "b", 2))]);
        let old = Connection::open(&path).unwrap();
        // The second message cannot be moved: its number is not a number.
        old.execute_batch(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET sql = replace(sql, 'sent_at  INTEGER', 'sent_at  TEXT   ') WHERE name = 'messages';",
        )
        .unwrap();
        drop(old);
        let old = Connection::open(&path).unwrap();
        old.execute("UPDATE messages SET sent_at = 'soon' WHERE id = '-Nb'", []).unwrap();
        drop(old);
        let before = std::fs::read(&path).unwrap();
        let Err(error) = History::open(&path, &empty_entry()) else { panic!("should not open") };
        assert!(format!("{error:#}").contains("it is unchanged"), "{error:#}");
        assert!(std::fs::read(&path).unwrap() == before);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn without_its_key_an_encrypted_history_stays_closed_and_gets_no_new_one() {
        let (path, entry) = (temp_file("keyless"), empty_entry());
        History::open(&path, &entry).unwrap().save(ME, "alice", &one("-Na", from("peter", "hi", 1))).unwrap();
        let before = std::fs::read(&path).unwrap();

        let missing = empty_entry();
        let Err(error) = History::open(&path, &missing) else { panic!("should not open") };
        assert!(format!("{error:#}").contains("hermes key import --history"), "{error:#}");
        assert!(HistoryKey::load(&missing).unwrap().is_none());

        let other = empty_entry();
        HistoryKey::ensure(&other).unwrap();
        let Err(error) = History::open(&path, &other) else { panic!("should not open") };
        assert!(format!("{error:#}").contains("another key"), "{error:#}");

        assert!(import_key(&path, &missing, &HistoryKey::generate().unwrap()).is_err());
        assert!(HistoryKey::load(&missing).unwrap().is_none());
        let backup = HistoryKey::from_text(&HistoryKey::load(&entry).unwrap().unwrap().to_text()).unwrap();
        import_key(&path, &missing, &backup).unwrap();
        import_key(&path, &other, &backup).unwrap();
        for entry in [&missing, &other] {
            assert_eq!(bodies(History::open(&path, entry).unwrap().recent(ME, 10).unwrap()), vec!["hi"]);
        }
        assert!(std::fs::read(&path).unwrap() == before);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_imported_key_does_not_replace_another_without_a_history() {
        let (path, entry) = (temp_file("none"), empty_entry());
        let saved = HistoryKey::ensure(&entry).unwrap();
        assert!(import_key(&path, &entry, &HistoryKey::generate().unwrap()).is_err());
        assert_eq!(HistoryKey::load(&entry).unwrap().unwrap().id(), saved.id());
        import_key(&path, &empty_entry(), &saved).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_message_moved_to_another_sender_is_not_shown() {
        let mut history = History::in_memory();
        history.save(ME, "alice", &[("-Na".into(), from("peter", "a", 1)), ("-Nb".into(), from("clark", "b", 2))]).unwrap();
        history.db.execute("UPDATE sealed SET sender = 'clark' WHERE sender = 'peter'", []).unwrap();
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["b"]);
    }

    #[test]
    fn an_opened_message_is_no_longer_locked() {
        let mut history = History::in_memory();
        let locked = Envelope { protection: Some(Protection::Locked), ..from("peter", "hermes1.closed", 1) };
        history.save(ME, "alice", &one("-Na", locked.clone())).unwrap();
        let (number, id, found) = history.locked(ME).unwrap().remove(0);
        assert_eq!((id.as_str(), &found), ("-Na", &locked));
        let opened = Envelope { body: "hello".into(), protection: Some(Protection::Sealed), ..locked };
        history.unlock(number, &opened).unwrap();
        assert!(history.locked(ME).unwrap().is_empty());
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["hello"]);
    }

    /// Set HERMES_TEST_HISTORY to a copy of a history from before 0.10; the
    /// copy is changed. Prints counts only.
    #[test]
    #[ignore = "needs a copy of a real history"]
    fn a_copy_of_a_real_history_is_encrypted_with_nothing_lost() {
        let path = std::path::PathBuf::from(std::env::var("HERMES_TEST_HISTORY").unwrap());
        type Stored = (i64, String, String, String, i64, bool, String, Vec<u8>);
        let stored = |table: &str| -> Vec<Stored> {
            let db = Connection::open(&path).unwrap();
            let query = format!(
                "SELECT number, account, sender, id, sent_at, outgoing, kind, CAST(message AS BLOB) FROM {table} ORDER BY number"
            );
            let mut query = db.prepare(&query).unwrap();
            let rows = query.query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?))
            });
            rows.unwrap().collect::<Result<_, _>>().unwrap()
        };
        let before = stored("messages");
        let history = History::open(&path, &empty_entry()).unwrap();
        let mut after = stored("sealed");
        for row in &mut after {
            let place = Place { account: &row.1, sender: &row.2, id: &row.3 };
            row.7 = history.key.open(&place, &row.7).expect("opens").to_vec();
        }
        assert!(before == after, "something changed");
        let bodies = before.iter().filter_map(|row| Some(serde_json::from_slice::<Envelope>(&row.7).ok()?.body));
        let long: Vec<String> = bodies.filter(|body| body.len() >= 8 && body.is_ascii()).collect();
        assert!(!long.iter().any(|body| contains(&path, body)), "a message is still readable");
        println!("{} messages encrypted; {} texts looked for in the file, none found", before.len(), long.len());
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_can_read_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_file("private");
        History::open(&path, &empty_entry()).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
