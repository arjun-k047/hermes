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

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, TransactionBehavior, params};

use crate::config::base_address;
use crate::firebase::{Envelope, kind_name};
use crate::message::{ChatMessage, Kind};

/// Name of the history file, in the folder of the settings file.
pub const HISTORY_FILE: &str = "history.db";
/// Layout of the file. A file with a higher number was written by a later
/// Hermes and is left alone.
const LAYOUT: i64 = 1;
/// What `kind` says in the file for an invitation that has been answered.
const ANSWERED: &str = "answered";
/// How long to wait for another Hermes that is writing.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// The history file, open.
pub struct History {
    db: Connection,
}

impl History {
    /// Opens the history at `path`, creating it if there is none.
    pub fn open(path: &Path) -> Result<Self> {
        let open = || -> Result<Self> {
            create_private(path)?;
            Self::prepare(Connection::open(path)?)
        };
        open().with_context(|| format!("could not open the message history {}", path.display()))
    }

    /// A history that is gone when it is closed.
    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self::prepare(Connection::open_in_memory().unwrap()).unwrap()
    }

    #[cfg(test)]
    pub fn sent_at_of_last(&self) -> i64 {
        self.db.query_row("SELECT sent_at FROM messages ORDER BY number DESC LIMIT 1", [], |row| row.get(0)).unwrap()
    }

    fn prepare(mut db: Connection) -> Result<Self> {
        db.busy_timeout(BUSY_TIMEOUT)?;
        // A message is deleted from Firebase as soon as it is saved, so saved
        // has to mean written to the disk.
        db.pragma_update(None, "synchronous", "FULL")?;
        db.pragma_update(None, "secure_delete", "ON")?;
        let setup = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let layout: i64 = setup.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match layout {
            0 => {
                setup.execute_batch(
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
                     CREATE INDEX by_time ON messages (account, sent_at, number);",
                )?;
                setup.pragma_update(None, "user_version", LAYOUT)?;
            }
            LAYOUT => {}
            _ => bail!("it was written by a newer version of Hermes; update this one"),
        }
        setup.commit()?;
        Ok(Self { db })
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
                    "DELETE FROM messages WHERE account = ?1 AND sender = ?2 AND id = ?3 AND sent_at <> ?4",
                    params![account, envelope.from, id, envelope.sent_at],
                )?;
            }
            saving.execute(
                "INSERT INTO messages (account, sender, id, sent_at, outgoing, kind, message)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT (account, sender, id) DO NOTHING",
                params![
                    account,
                    envelope.from,
                    id,
                    envelope.sent_at,
                    envelope.from == own_uid,
                    envelope.kind,
                    serde_json::to_string(envelope)?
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
            "SELECT id, message FROM messages WHERE account = ?1 AND kind LIKE ?2
             ORDER BY sent_at DESC, number DESC LIMIT ?3",
        )?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = query.query_map(params![account, kind, limit], read)?;
        let mut messages: Vec<ChatMessage> = rows.collect::<Result<Vec<_>, _>>()?.into_iter().flatten().collect();
        messages.reverse();
        Ok(messages)
    }

    /// The number of the message added last.
    pub fn last_number(&self) -> Result<i64> {
        Ok(self.db.query_row("SELECT coalesce(max(number), 0) FROM messages", [], |row| row.get(0))?)
    }

    /// The messages `account` received that were added after `number`, oldest
    /// first, and the number to ask with next time.
    pub fn received_after(&self, account: &str, number: i64) -> Result<(Vec<ChatMessage>, i64)> {
        // Asked first: a message added between the two queries comes next time.
        let last = self.last_number()?.max(number);
        let mut query = self.db.prepare(
            "SELECT id, message FROM messages
             WHERE account = ?1 AND number > ?2 AND number <= ?3 AND NOT outgoing ORDER BY sent_at, number",
        )?;
        let rows = query.query_map(params![account, number, last], read)?;
        Ok((rows.collect::<Result<Vec<_>, _>>()?.into_iter().flatten().collect(), last))
    }

    /// Marks the invitations `account` received from the user `sender`, or
    /// from `address`, as answered. They stay in the history. The address
    /// counts too, because someone who made a new account has a new user ID.
    pub fn answer_invitations(&self, account: &str, sender: &str, address: &str) -> Result<()> {
        self.db.execute(
            "UPDATE messages SET kind = ?1 WHERE account = ?2 AND kind = ?3 AND NOT outgoing
             AND (sender = ?4 OR (json_valid(message) AND json_extract(message, '$.fromEmail') = ?5))",
            params![ANSWERED, account, kind_name(Kind::Invite), sender, base_address(address)],
        )?;
        Ok(())
    }

    /// The messages of `account` that could not be opened, with their numbers
    /// and IDs, oldest first.
    pub fn locked(&self, account: &str) -> Result<Vec<(i64, String, Envelope)>> {
        let mut query = self.db.prepare(
            "SELECT number, id, message FROM messages WHERE account = ?1 AND json_valid(message)
             AND json_extract(message, '$.protection') = 'locked' ORDER BY sent_at, number",
        )?;
        let rows = query.query_map([account], |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, String>(2)?)))?;
        let rows = rows.collect::<Result<Vec<_>, _>>()?;
        Ok(rows.into_iter().filter_map(|(number, id, text)| Some((number, id, serde_json::from_str(&text).ok()?))).collect())
    }

    /// Puts the opened form of a message in the place of the locked one.
    pub fn unlock(&self, number: i64, opened: &Envelope) -> Result<()> {
        let message = serde_json::to_string(opened)?;
        self.db.execute("UPDATE messages SET message = ?1 WHERE number = ?2", params![message, number])?;
        Ok(())
    }

    /// The IDs of the invitations `account` has answered.
    pub fn answered(&self, account: &str) -> Result<Vec<String>> {
        let mut query = self.db.prepare("SELECT id FROM messages WHERE account = ?1 AND kind = ?2")?;
        let ids = query.query_map(params![account, ANSWERED], |row| row.get(0))?;
        Ok(ids.collect::<Result<_, _>>()?)
    }
}

/// Whether a stored message is an invitation that waits for an answer: the
/// rules let a stranger put one under their own user ID, and no other.
pub fn is_waiting(id: &str, envelope: &Envelope) -> bool {
    id == envelope.from && envelope.kind == kind_name(Kind::Invite)
}

fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Option<ChatMessage>> {
    let (id, message): (String, String) = (row.get(0)?, row.get(1)?);
    Ok(serde_json::from_str::<Envelope>(&message).ok().map(|envelope| envelope.to_chat_message(&id)))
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
        let path = temp_file("reopen");
        let mut original = from("bob", "two\nlines \u{1f600} '; DROP TABLE messages; --", 1_797_500_000_000);
        original.from_name = Some("Bob".into());
        original.group = Some("team".into());
        History::open(&path).unwrap().save(ME, "alice", &one("-Na", original.clone())).unwrap();
        let again = History::open(&path).unwrap();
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
        let path = temp_file("two");
        let (mut window, mut other) = (History::open(&path).unwrap(), History::open(&path).unwrap());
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
        history.save(ME, "alice", &one("-Nold", invitation("carol-before", 1).1)).unwrap();
        let mut again = invitation("carol", 2);
        again.1.from_email = "carol@example.com".into();
        history.db.execute("UPDATE messages SET message = replace(message, 'carol-before@', 'carol@')", []).unwrap();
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
                "CREATE TRIGGER full BEFORE INSERT ON messages WHEN new.id = '-Nb'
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
        let Err(error) = History::open(&path) else { panic!("should not open") };
        assert!(format!("{error:#}").contains(HISTORY_FILE), "{error:#}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_file_of_a_newer_version_is_left_alone() {
        let path = temp_file("newer");
        History::open(&path).unwrap().db.pragma_update(None, "user_version", LAYOUT + 1).unwrap();
        let Err(error) = History::open(&path) else { panic!("should not open") };
        assert!(format!("{error:#}").contains("newer version"), "{error:#}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_damaged_entry_does_not_hide_the_others() {
        let mut history = History::in_memory();
        history.save(ME, "alice", &[("-Na".into(), from("bob", "a", 1)), ("-Nb".into(), from("bob", "b", 2))]).unwrap();
        history.db.execute("UPDATE messages SET message = '{' WHERE id = '-Na'", []).unwrap();
        assert_eq!(bodies(history.recent(ME, 10).unwrap()), vec!["b"]);
        assert_eq!(bodies(history.received_after(ME, 0).unwrap().0), vec!["b"]);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_can_read_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_file("private");
        History::open(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
