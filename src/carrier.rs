//! Choosing how each message travels: Firebase or Gmail.
//!
//! An account can use Firebase (after `hermes setup --firebase`), Gmail
//! (after `hermes setup` with an app password), or both. [`Carrier`] holds
//! whichever are set up and routes every message: recipients who use Hermes
//! on Firebase get it there, everyone else by Gmail. Reading and watching
//! combine both, so the rest of Hermes sees one stream of chat messages.
//! Chat is encrypted on both routes; see [`crate::keys`].

use std::cell::RefCell;
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use crate::cloud::Cloud;
use crate::config::{Settings, base_address};
use crate::contacts;
use crate::firebase;
use crate::invite::{Request, pending_requests};
use crate::keys::{KEYS_FILE, Keys};
use crate::message::{ChatMessage, Kind, OutgoingMessage};
use crate::seal::{self, Identity, PublicKeys};
use crate::secrets;
use crate::transport::{GmailTransport, Transport};
use crate::watch::WatchEvent;

/// The ways an account can send and receive.
pub struct Carrier {
    pub cloud: Option<Cloud>,
    pub gmail: Option<GmailTransport>,
}

/// Where a message went.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// Recipients reached through Firebase.
    pub firebase: Vec<String>,
    /// Recipients reached by Gmail.
    pub gmail: Vec<String>,
}

/// What two people compare to check each other's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Safety {
    /// The number both should see.
    pub number: String,
    /// The other person's keys it was made from.
    pub keys: PublicKeys,
    /// The user has confirmed these keys before.
    pub checked: bool,
    /// They are not the keys known until now.
    pub changed: bool,
}

/// The known keys of `account`, from the file next to the settings.
pub fn open_keys(account: &str) -> Result<Arc<Keys>> {
    let Some(settings) = crate::config::config_path() else {
        bail!("no user configuration folder found, so there is nowhere to keep encryption keys");
    };
    Ok(Arc::new(Keys::open(account, &settings.with_file_name(KEYS_FILE))?))
}

impl Carrier {
    /// Opens whatever `account` has set up: Firebase when a Hermes sign-in
    /// is saved for it and the project is known, Gmail when an app password
    /// is saved. Each account uses only its own sign-in and password.
    pub fn open(account: &str, settings: &Settings) -> Result<Self> {
        let keys = open_keys(account)?;
        let signed_in = secrets::load_optional(&secrets::firebase_entry_for(account)?)?.is_some();
        let cloud = match signed_in {
            true => {
                let section = settings.firebase.as_ref();
                let Some(config) = firebase::resolve_config(
                    section.and_then(|firebase| firebase.api_key.as_deref()),
                    section.and_then(|firebase| firebase.database_url.as_deref()),
                    (firebase::BUILT_IN_API_KEY, firebase::BUILT_IN_DATABASE_URL),
                ) else {
                    bail!(
                        "this account signed in to Firebase, but this copy of Hermes does not know the Firebase \
                         project; add api_key and database_url under [firebase] in the settings file"
                    );
                };
                Cloud::open(config?, account, Arc::clone(&keys))?
            }
            false => None,
        };
        let gmail = secrets::load_optional(&secrets::entry_for(account)?)?
            .map(|password| GmailTransport::new(account, password, keys));
        if cloud.is_none() && gmail.is_none() {
            bail!(
                "nothing is set up for {account}; run `hermes setup --firebase {account}` to use Firebase, \
                 or `hermes setup {account}` to use Gmail"
            );
        }
        Ok(Self { cloud, gmail })
    }

    /// Sends `message` to everyone in its `to` list, through Firebase where
    /// the recipient uses it and by Gmail otherwise.
    ///
    /// Recipients who cannot be reached either way are named in the error.
    /// Firebase goes first; if Gmail then fails, the error says who already
    /// has the message. Chat is encrypted for everyone; when that is not
    /// possible for one of them, nothing is sent.
    pub async fn send(&self, message: &OutgoingMessage) -> Result<Delivery> {
        let sealed = message.kind == Kind::Chat && !message.plain;
        let mut on_firebase: Vec<(String, String)> = Vec::new();
        let mut by_mail: Vec<String> = Vec::new();
        for address in &message.to {
            match &self.cloud {
                Some(cloud) => match cloud.uid_for(address).await? {
                    Some(uid) => on_firebase.push((address.clone(), uid)),
                    None => by_mail.push(address.clone()),
                },
                None => by_mail.push(address.clone()),
            }
        }
        if !by_mail.is_empty() && self.gmail.is_none() {
            let names: Vec<String> = by_mail.iter().map(|address| base_address(address)).collect();
            bail!(
                "{} not on Hermes yet and Gmail is not set up for you, so nothing was sent; send them the \
                 line `hermes invite` prints by any other app, or set up Gmail with `hermes setup`",
                names.join(", ") + if names.len() == 1 { " is" } else { " are" }
            );
        }
        let by_gmail = OutgoingMessage { to: by_mail.clone(), ..message.clone() };
        if let Some(gmail) = &self.gmail
            && !by_mail.is_empty()
        {
            // Before anything goes out by the other route.
            self.check_mail(gmail, &by_gmail).await?;
        }
        let mut delivery = Delivery::default();
        if let Some(cloud) = &self.cloud
            && !on_firebase.is_empty()
        {
            if sealed {
                cloud.send_sealed(message, &on_firebase).await?;
            } else {
                let uids: Vec<String> = on_firebase.iter().map(|(_, uid)| uid.clone()).collect();
                cloud.send(message, &uids).await?;
            }
            delivery.firebase = on_firebase.into_iter().map(|(address, _)| address).collect();
        }
        if let Some(gmail) = &self.gmail
            && !by_mail.is_empty()
        {
            let sent = gmail.send(&by_gmail).await;
            if !delivery.firebase.is_empty() {
                let (reached, missed) = (delivery.firebase.join(", "), by_mail.join(", "));
                sent.with_context(|| format!("delivered to {reached} on Hermes, but not to {missed} by Gmail"))?;
            } else {
                sent?;
            }
            delivery.gmail = by_mail;
        }
        Ok(delivery)
    }

    /// Makes sure the account has a key for a mail to carry, also an
    /// invitation, so that the answer can be encrypted. For chat, also that it
    /// can be encrypted for everyone.
    async fn check_mail(&self, gmail: &GmailTransport, mail: &OutgoingMessage) -> Result<()> {
        let own = self.identity().await;
        if mail.kind == Kind::Chat && !mail.plain {
            own?;
            gmail.keys.seal_mail(mail)?;
        }
        Ok(())
    }

    fn keys(&self) -> Result<&Keys> {
        let gmail = self.gmail.as_ref().map(|gmail| &gmail.keys);
        let Some(keys) = self.cloud.as_ref().map(Cloud::keys).or(gmail) else { bail!("nothing is set up") };
        Ok(keys)
    }

    /// The account's own keys, made and published if there are none yet.
    pub async fn identity(&self) -> Result<Identity> {
        match &self.cloud {
            Some(cloud) => cloud.ready().await,
            None => self.keys()?.ensure_identity(),
        }
    }

    /// Replaces the account's keys with new ones.
    pub async fn reset_keys(&self) -> Result<()> {
        match &self.cloud {
            Some(cloud) => cloud.reset_keys().await,
            None => self.keys()?.save_identity(&Identity::generate()?),
        }
    }

    /// Uses `identity`, brought from another computer, and returns the messages
    /// in the history that it opens.
    pub async fn import_keys(&self, identity: &Identity) -> Result<Vec<ChatMessage>> {
        match &self.cloud {
            Some(cloud) => {
                cloud.import_keys(identity).await?;
                cloud.reopen().await
            }
            None => self.keys()?.save_identity(identity).map(|()| Vec::new()),
        }
    }

    /// What to compare with `address`, for the keys they use now: those in the
    /// database, or else the latest that came with their mail.
    pub async fn safety(&self, address: &str) -> Result<Safety> {
        let (own, keys) = (self.identity().await?, self.keys()?);
        let known = keys.of(address)?;
        let there = match &self.cloud {
            Some(cloud) => cloud.keys_for(address).await?,
            None => None,
        };
        let latest = || known.as_ref().map(|known| known.offered.as_ref().unwrap_or(&known.keys).clone());
        let Some(theirs) = there.or_else(latest) else {
            bail!("there is no encryption key for {address} yet; they need to open Hermes 0.7 or later once");
        };
        let number = seal::safety_number((keys.account(), own.public()), (address, &theirs));
        let changed = known.as_ref().is_some_and(|known| known.keys != theirs);
        Ok(Safety { number, checked: !changed && known.is_some_and(|known| known.checked), changed, keys: theirs })
    }

    /// Records that the user compared the number for `keys` with `address`,
    /// and returns the messages in the history that can be opened now.
    pub async fn confirm(&self, address: &str, keys: &PublicKeys) -> Result<Vec<ChatMessage>> {
        self.keys()?.confirm(address, keys)?;
        match &self.cloud {
            Some(cloud) => cloud.reopen().await,
            None => Ok(Vec::new()),
        }
    }

    /// Records `address` as accepted on Firebase, when Firebase is set up
    /// and they use it. Returns whether they were found there.
    pub async fn accept_contact(&self, address: &str) -> Result<bool> {
        let Some(cloud) = &self.cloud else { return Ok(false) };
        match cloud.uid_for(address).await? {
            Some(uid) => {
                cloud.accept_contact(&uid, address).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Withdraws that acceptance, so their messages are no longer let in.
    /// Returns whether they were found on Firebase.
    pub async fn revoke_contact(&self, address: &str) -> Result<bool> {
        match &self.cloud {
            Some(cloud) => cloud.revoke_contact(address).await,
            None => Ok(false),
        }
    }

    /// Records every saved friend who uses Firebase as accepted there.
    pub async fn sync_contacts(&self, settings: &Settings) -> Result<usize> {
        match &self.cloud {
            Some(cloud) => cloud.sync_contacts(&contacts::friend_addresses(settings)).await,
            None => Ok(0),
        }
    }

    /// Brings the history on this computer up to date with Firebase. When that
    /// fails, what is already in it can still be shown, so it is a warning.
    pub async fn collect(&self) {
        if let Some(cloud) = &self.cloud
            && let Err(error) = cloud.collect().await
        {
            eprintln!("warning: could not collect new messages from Hermes: {error:#}");
        }
    }

    /// Up to `limit` of the newest chat messages from both routes, oldest
    /// first. `criteria` is the Gmail search (see [`crate::watch::chat_criteria`]).
    pub async fn recent(&self, limit: usize, criteria: &str) -> Result<Vec<ChatMessage>> {
        let mut messages = Vec::new();
        if let Some(cloud) = &self.cloud {
            self.collect().await;
            messages.extend(cloud.recent(limit)?);
        }
        if let Some(gmail) = &self.gmail {
            messages.extend(gmail.recent(limit, criteria).await?);
        }
        Ok(newest(messages, limit))
    }

    /// Up to `limit` of the newest invitations from both routes, oldest first.
    pub async fn invitations(&self, limit: usize) -> Result<Vec<ChatMessage>> {
        let mut messages = Vec::new();
        if let Some(cloud) = &self.cloud {
            self.collect().await;
            messages.extend(cloud.invitations(limit)?);
        }
        if let Some(gmail) = &self.gmail {
            let criteria = format!("HEADER {} invite", crate::message::KIND_HEADER);
            messages.extend(gmail.recent(limit, &criteria).await?);
        }
        Ok(newest(messages, limit))
    }

    /// The chat requests among `found` that have not been answered.
    pub fn requests_among(&self, found: &[ChatMessage], settings: &Settings, account: &str) -> Result<Vec<Request>> {
        let answered = self.cloud.as_ref().map_or(Ok(Vec::new()), Cloud::answered)?;
        let is_open = |message: &&ChatMessage| message.message_id.as_ref().is_none_or(|id| !answered.contains(id));
        let open: Vec<ChatMessage> = found.iter().filter(is_open).cloned().collect();
        Ok(pending_requests(&open, settings, account))
    }

    /// Watches every route at once, reporting to `on_event`, until Ctrl+C or
    /// an error that retrying cannot fix. `criteria` is rebuilt before each
    /// Gmail search, as in [`Transport::watch`]. `position` is where the
    /// history ended when it was last shown ([`Cloud::position`]).
    pub async fn watch(&self, criteria: &dyn Fn() -> String, position: i64, on_event: &mut dyn FnMut(WatchEvent<'_>)) -> Result<()> {
        // Both watchers run on this thread and call `on_event` without
        // awaiting inside it, so the borrows below never overlap.
        let shared = RefCell::new(on_event);
        let mut from_cloud = |event: WatchEvent<'_>| (shared.borrow_mut())(event);
        let mut from_gmail = |event: WatchEvent<'_>| (shared.borrow_mut())(event);
        match (&self.cloud, &self.gmail) {
            (Some(cloud), Some(gmail)) => tokio::select! {
                watched = cloud.watch(position, &mut from_cloud) => watched,
                watched = gmail.watch(criteria, &mut from_gmail) => watched,
            },
            (Some(cloud), None) => cloud.watch(position, &mut from_cloud).await,
            (None, Some(gmail)) => gmail.watch(criteria, &mut from_gmail).await,
            (None, None) => Ok(()),
        }
    }
}

/// Keeps the `limit` newest of `messages`, sorted oldest first by their date.
/// Messages without a readable date sort first.
fn newest(mut messages: Vec<ChatMessage>, limit: usize) -> Vec<ChatMessage> {
    messages.sort_by_key(timestamp);
    let skip = messages.len().saturating_sub(limit);
    messages.into_iter().skip(skip).collect()
}

/// Seconds since 1970 of a message's date, which may carry any time zone.
fn timestamp(message: &ChatMessage) -> i64 {
    message
        .date
        .as_deref()
        .and_then(mail_parser::DateTime::parse_rfc3339)
        .map_or(i64::MIN, |date| date.to_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Kind;
    use crate::cloud::tests::{cloud, cloud_of, database, outgoing, private, published, run};
    use crate::message::Protection;
    use crate::seal::tests::identity;
    use crate::testing::{self, Reply};

    fn at(date: Option<&str>, body: &str) -> ChatMessage {
        ChatMessage {
            from: "bob@example.com".into(),
            from_name: None,
            to: vec![],
            group: None,
            body: body.into(),
            message_id: None,
            in_reply_to: None,
            date: date.map(str::to_owned),
            hermes: true,
            kind: Kind::Chat,
            key: None,
            protection: None,
            sender_unverified: false,
        }
    }

    #[test]
    fn messages_from_both_routes_are_ordered_by_time_across_zones() {
        let messages = vec![
            at(Some("2026-12-17T15:30:00+05:30"), "mail, 10:00 UTC"),
            at(Some("2026-12-17T09:59:00Z"), "firebase, 09:59 UTC"),
            at(None, "undated"),
            at(Some("2026-12-17T10:01:00Z"), "firebase, 10:01 UTC"),
        ];
        let bodies: Vec<String> = newest(messages.clone(), 10).into_iter().map(|message| message.body).collect();
        assert_eq!(bodies, vec!["undated", "firebase, 09:59 UTC", "mail, 10:00 UTC", "firebase, 10:01 UTC"]);
        let last_two: Vec<String> = newest(messages, 2).into_iter().map(|message| message.body).collect();
        assert_eq!(last_two, vec!["mail, 10:00 UTC", "firebase, 10:01 UTC"]);
    }

    /// Answers address lookups: bob is `u2`, carol is `u3`, nobody else is
    /// known. Their keys are 2 and 3, and those of the user (`u1`) are 1.
    fn directory(request: &testing::Request) -> Reply {
        match request.path() {
            "/keys/u1.json" => Reply::ok(published(1)),
            "/keys/u2.json" => Reply::ok(published(2)),
            "/keys/u3.json" => Reply::ok(published(3)),
            "/emailToUid/bob@example,com.json" => Reply::ok("\"u2\""),
            "/emailToUid/carol@example,com.json" => Reply::ok("\"u3\""),
            _ => Reply::ok("null"),
        }
    }

    fn to(addresses: &[&str]) -> OutgoingMessage {
        OutgoingMessage { to: addresses.iter().map(|address| address.to_string()).collect(), ..outgoing("hi") }
    }

    #[test]
    fn each_recipient_gets_one_copy_under_their_own_id() {
        run(async {
            let server = database(directory).await;
            let carrier = Carrier { cloud: Some(cloud(&server)), gmail: None };
            let delivery = carrier.send(&to(&["bob+hermes@example.com", "carol+hermes@example.com"])).await.unwrap();
            assert_eq!(delivery.firebase, vec!["bob+hermes@example.com", "carol+hermes@example.com"]);
            assert!(delivery.gmail.is_empty());
            let write = server.database_requests().pop().unwrap();
            assert_eq!((write.method.as_str(), write.path()), ("PATCH", "/.json"));
            let update: serde_json::Value = serde_json::from_str(&write.body).unwrap();
            let folders: Vec<&str> = update.as_object().unwrap().keys().map(|path| path.rsplit_once('/').unwrap().0).collect();
            assert_eq!(folders, vec!["inbox/u2", "inbox/u3"]);
            for message in update.as_object().unwrap().values() {
                assert_eq!(message["from"], "u1", "the signed-in user, not the mail account");
                assert_eq!(message["to"], serde_json::json!(["bob@example.com", "carol@example.com"]));
            }
        });
    }

    #[test]
    fn chat_is_encrypted_unless_asked_otherwise() {
        run(async {
            let server = database(directory).await;
            let carrier = Carrier { cloud: Some(cloud_of(&server, "bruce@example.com", 1)), gmail: None };
            let stored = || server.database_requests().pop().unwrap().body;
            carrier.send(&private("under the bridge")).await.unwrap();
            assert!(stored().contains("hermes1.") && !stored().contains("bridge"));
            carrier.send(&outgoing("under the bridge")).await.unwrap();
            assert!(stored().contains("under the bridge"), "plain was set");
            let kept: Vec<_> = carrier.recent(9, "").await.unwrap().iter().map(|message| message.protection).collect();
            assert_eq!(kept, vec![Some(Protection::Sealed), Some(Protection::Plain)]);
        });
    }

    #[test]
    fn nothing_goes_out_by_firebase_when_the_mail_cannot_be_encrypted() {
        run(async {
            let server = database(directory).await;
            let cloud = cloud_of(&server, "bruce@example.com", 1);
            let keys = Arc::new(Keys::in_memory("bruce@example.com"));
            let gmail = GmailTransport::new("bruce@example.com", "unused".into(), keys);
            let carrier = Carrier { cloud: Some(cloud), gmail: Some(gmail) };
            let message = OutgoingMessage { to: vec!["bob@example.com".into(), "peter@example.com".into()], ..private("hi") };
            let error = carrier.send(&message).await.unwrap_err().to_string();
            assert!(error.contains("no encryption key for peter@example.com"), "{error}");
            assert!(server.database_requests().iter().all(|request| request.method == "GET"), "bob got no copy");
        });
    }

    #[test]
    fn a_first_invitation_by_mail_already_carries_a_key() {
        run(async {
            let new = || GmailTransport::new("bruce@example.com", "unused".into(), Arc::new(Keys::in_memory("bruce@example.com")));
            let carrier = Carrier { cloud: None, gmail: Some(new()) };
            let gmail = carrier.gmail.as_ref().unwrap();
            let invite = OutgoingMessage { kind: Kind::Invite, ..private("hi") };
            assert_eq!(gmail.keys.seal_mail(&invite).unwrap().key, None, "nothing there yet");
            carrier.check_mail(gmail, &invite).await.unwrap();
            let own = gmail.keys.identity().unwrap().unwrap();
            assert_eq!(gmail.keys.seal_mail(&invite).unwrap().key, Some(own.public().to_text()));
            assert!(carrier.check_mail(gmail, &private("hi")).await.is_err(), "no key for the recipient");
        });
    }

    #[test]
    fn both_people_compare_the_same_number_and_a_swapped_key_shows() {
        run(async {
            // Whoever runs the database gives each of them a key of their own.
            let swapped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let swap = std::sync::Arc::clone(&swapped);
            let people = move |mine: u8, theirs: u8| {
                let swap = std::sync::Arc::clone(&swap);
                move |request: &testing::Request| match request.path() {
                    "/keys/u1.json" => Reply::ok(published(mine)),
                    "/keys/u2.json" if swap.load(std::sync::atomic::Ordering::SeqCst) => Reply::ok(published(9)),
                    "/keys/u2.json" => Reply::ok(published(theirs)),
                    path if path.starts_with("/emailToUid/") => Reply::ok("\"u2\""),
                    _ => Reply::ok("null"),
                }
            };
            let (one, two) = (database(people(1, 2)).await, database(people(2, 1)).await);
            let bruce = Carrier { cloud: Some(cloud_of(&one, "bruce@example.com", 1)), gmail: None };
            let peter = Carrier { cloud: Some(cloud_of(&two, "peter@example.com", 2)), gmail: None };
            let (his, hers) =
                (bruce.safety("peter@example.com").await.unwrap(), peter.safety("bruce@example.com").await.unwrap());
            assert_eq!(his.number, hers.number);
            assert!(!his.checked && !his.changed);
            bruce.confirm("peter@example.com", &his.keys).await.unwrap();
            assert!(bruce.safety("peter@example.com").await.unwrap().checked);

            swapped.store(true, std::sync::atomic::Ordering::SeqCst);
            let after = bruce.safety("peter@example.com").await.unwrap();
            assert!(after.changed && !after.checked && after.number != his.number);
            assert_eq!(&after.keys, identity(9).public());
            let to_peter = OutgoingMessage { to: vec!["peter@example.com".into()], ..private("hi") };
            let error = bruce.send(&to_peter).await.unwrap_err().to_string();
            assert!(error.contains("HAS CHANGED") && error.contains("hermes verify"), "{error}");
        });
    }

    #[test]
    fn nothing_is_sent_when_one_recipient_cannot_be_reached() {
        run(async {
            let server = database(directory).await;
            let carrier = Carrier { cloud: Some(cloud(&server)), gmail: None };
            let error = carrier.send(&to(&["bob@example.com", "dave@example.com"])).await.unwrap_err().to_string();
            assert!(error.contains("dave@example.com is not on Hermes"), "{error}");
            assert!(server.database_requests().iter().all(|request| request.method == "GET"), "bob got no copy");
        });
    }

    #[test]
    fn a_failed_lookup_is_an_error_and_not_a_missing_friend() {
        run(async {
            let server = database(|_| Reply::Full(500, String::new())).await;
            let carrier = Carrier { cloud: Some(cloud(&server)), gmail: None };
            let error = carrier.send(&to(&["bob@example.com"])).await.unwrap_err().to_string();
            assert!(error.contains("500") && !error.contains("not on Hermes"), "{error}");
            assert!(carrier.accept_contact("bob@example.com").await.is_err());
        });
    }

    #[test]
    fn without_a_connection_the_history_is_still_shown() {
        run(async {
            let online = std::sync::atomic::AtomicBool::new(true);
            let server = database(move |request| {
                if request.path() != "/inbox/u1.json" {
                    return Reply::ok("null");
                }
                if !online.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return Reply::Hangup;
                }
                Reply::ok(serde_json::json!({ "-Na": { "from": "u2", "fromEmail": "bob@example.com", "to": [], "body": "kept", "sentAt": 1, "kind": "chat" } }))
            })
            .await;
            let carrier = Carrier { cloud: Some(cloud(&server)), gmail: None };
            for _ in 0..2 {
                let found = carrier.recent(20, "").await.unwrap();
                assert_eq!(found.iter().map(|message| message.body.as_str()).collect::<Vec<_>>(), vec!["kept"]);
            }
        });
    }

    #[test]
    fn an_answered_request_does_not_come_back_when_the_friend_is_removed() {
        run(async {
            let server = database(|request| {
                let invite = serde_json::json!({ "from": "u2", "fromEmail": "bob@example.com", "to": [], "body": "hi", "sentAt": 1, "kind": "invite" });
                match (request.method.as_str(), request.path()) {
                    ("GET", "/inbox/u1.json") => Reply::ok(serde_json::json!({ "-Na": invite })),
                    ("GET", "/emailToUid/bob@example,com.json") => Reply::ok("\"u2\""),
                    _ => Reply::ok("null"),
                }
            })
            .await;
            let carrier = Carrier { cloud: Some(cloud(&server)), gmail: None };
            let nobody = Settings::default();
            let found = carrier.recent(20, "").await.unwrap();
            assert_eq!(carrier.requests_among(&found, &nobody, "alice@example.com").unwrap().len(), 1);
            carrier.accept_contact("bob@example.com").await.unwrap();
            let found = carrier.recent(20, "").await.unwrap();
            assert_eq!(found.len(), 1, "still in the history");
            assert!(carrier.requests_among(&found, &nobody, "alice@example.com").unwrap().is_empty());
        });
    }

    #[test]
    fn only_invitations_count_as_invitations() {
        run(async {
            let server = database(|request| {
                if !request.path().starts_with("/inbox/") {
                    return Reply::ok("null");
                }
                let message = |kind: &str| {
                    serde_json::json!({ "from": "u9", "fromEmail": "mallory@example.net", "to": [], "body": kind, "sentAt": 1, "kind": kind })
                };
                Reply::ok(serde_json::json!({ "-Na": message("chat"), "-Nb": message("invite"), "-Nc": message("INVITED") }))
            })
            .await;
            let carrier = Carrier { cloud: Some(cloud(&server)), gmail: None };
            let found = carrier.invitations(50).await.unwrap();
            assert_eq!(found.iter().map(|message| message.body.as_str()).collect::<Vec<_>>(), vec!["invite"]);
        });
    }

    #[test]
    fn damaged_dates_sort_first_and_never_panic() {
        let messages = ["2026-12-17T10:00:00Z", "", "yesterday", "9999-99-99T99:99:99Z", "2026-12-17T10:00:00"]
            .map(|date| at(Some(date), date))
            .to_vec();
        assert_eq!(newest(messages.clone(), 10).len(), 5);
        assert!(newest(messages.clone(), 0).is_empty());
        assert_eq!(newest(messages, 5)[0].body, "");
    }
}
