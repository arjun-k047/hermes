//! Attacks on Hermes, run against the real client on every `cargo test`.
//!
//! The attacker here is stronger than the security rules allow anyone to be:
//! they run the database or the mailbox, read everything in it, change it and
//! answer whatever they like. Everything happens on a local HTTPS server with
//! made-up accounts. Bruce (`u1`) is attacked, Peter (`u2`) and Clark (`u3`)
//! are his friends, and Mallory (`u9`) is the attacker.
//!
//! `scripts/attack.mjs` prints what each one tries and how Hermes answers. What
//! only the rules stop is tested in [`crate::rules`].

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::carrier::Carrier;
use crate::cloud::Cloud;
use crate::cloud::tests::{cloud_of, database, private, published, run};
use crate::config::Settings;
use crate::keys::Keys;
use crate::message::{self, ChatMessage, Kind, OutgoingMessage, Protection};
use crate::seal::tests::identity;
use crate::seal::{self, Content, Context, PublicKeys};
use crate::testing::{FakeFirebase, Reply};
use crate::{view, watch};

const BRUCE: &str = "bruce@example.com";
const PETER: &str = "peter@example.com";
/// When the messages here were written, in seconds since 1970.
const THEN: i64 = 1_797_700_000;

/// Reports an attack whose checks have all passed.
fn held(attack: &str, answer: &str) {
    println!("HELD   {attack}\n       {answer}");
}

/// Reports an attack Hermes cannot stop, and what the user has against it.
fn known_limit(attack: &str, answer: &str) {
    println!("LIMIT  {attack}\n       {answer}");
}

/// A database in the hands of the attacker: it answers reads with whatever was
/// put there and accepts every write.
struct Hostile {
    server: FakeFirebase,
    stored: Arc<Mutex<HashMap<String, Value>>>,
}

impl Hostile {
    /// Starts with everybody's real keys and addresses.
    async fn start() -> Self {
        let mut start = HashMap::new();
        for (uid, name, number) in [("u1", "bruce", 1), ("u2", "peter", 2), ("u3", "clark", 3), ("u9", "mallory", 9)] {
            start.insert(format!("/keys/{uid}.json"), published(number));
            start.insert(format!("/emailToUid/{name}@example,com.json"), json!(uid));
        }
        let stored = Arc::new(Mutex::new(start));
        let answers = Arc::clone(&stored);
        let server = database(move |request| match request.method.as_str() {
            "GET" => Reply::ok(answers.lock().unwrap().get(request.path()).unwrap_or(&Value::Null)),
            _ => Reply::ok("null"),
        })
        .await;
        Self { server, stored }
    }

    fn put(&self, path: &str, value: Value) {
        self.stored.lock().unwrap().insert(format!("/{path}.json"), value);
    }

    /// Bruce, who knows the real keys of his friends.
    fn bruce(&self) -> Cloud {
        let bruce = self.new_bruce();
        for (address, number) in [(PETER, 2), ("clark@example.com", 3)] {
            bruce.keys().see(address, identity(number).public(), 1).unwrap();
        }
        bruce
    }

    /// Bruce before he has had contact with anybody.
    fn new_bruce(&self) -> Cloud {
        cloud_of(&self.server, BRUCE, 1)
    }

    /// Has `bruce` collect `inbox` and returns what is in his history.
    async fn deliver(&self, bruce: &Cloud, inbox: Value) -> Vec<ChatMessage> {
        self.put("inbox/u1", inbox);
        bruce.collect().await.unwrap();
        bruce.recent(1000).unwrap()
    }

    /// What was written to the database, as text.
    fn written(&self) -> Vec<String> {
        let requests = self.server.database_requests().into_iter();
        requests.filter(|request| request.method != "GET").map(|request| request.body).collect()
    }
}

/// A message as Peter's Hermes stores it in Bruce's inbox.
fn from_peter(id: &str, body: &str) -> Value {
    sealed((2, PETER, "u2"), 1, id, &[BRUCE], body)
}

fn sealed((sender, email, uid): (u8, &str, &str), recipient: u8, id: &str, to: &[&str], body: &str) -> Value {
    let to: Vec<String> = to.iter().map(|address| address.to_string()).collect();
    let bound = crate::cloud::sealed_id(uid, id);
    let context = Context { id: &bound, from: email, to: &to };
    let content = Content { sent: THEN, name: Some("Peter".into()), group: None, body: body.into() };
    let body = seal::seal(&identity(sender), identity(recipient).public(), &context, &content).unwrap();
    json!({ "from": uid, "fromEmail": email, "to": to, "body": body, "sentAt": THEN * 1000, "kind": "chat" })
}

fn altered(message: &Value, field: &str, value: Value) -> Value {
    let mut copy = message.clone();
    copy[field] = value;
    copy
}

/// The lines Bruce's window shows for `messages`.
fn window(messages: &[ChatMessage]) -> Vec<String> {
    let mut settings = Settings::default();
    settings.friends.insert("peter".into(), PETER.into());
    settings.friends.insert("clark".into(), "clark@example.com".into());
    let shown = messages.iter().filter(|message| watch::shown_in_inbox(message, &settings, BRUCE));
    shown.map(|message| view::inbox_line(message, &settings, BRUCE)).collect()
}

/// Whether `messages` has one with `text` that passes for an encrypted one.
fn passes(messages: &[ChatMessage], text: &str) -> bool {
    messages.iter().any(|message| message.body.contains(text) && message.protection == Some(Protection::Sealed))
}

fn to_peter(body: &str) -> OutgoingMessage {
    OutgoingMessage { to: vec![PETER.into()], ..private(body) }
}

/// Numbers that look random and are the same on every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }
}

#[test]
fn tampered_ciphertext() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let original = from_peter("-Na", "pay clark 10");
        let text = original["body"].as_str().unwrap().to_owned();
        let mut inbox = serde_json::Map::new();
        // One character changed, all over the message.
        for at in (8..text.len()).step_by(9).chain(text.len() - 4..text.len() - 1) {
            let mut changed = text.clone().into_bytes();
            changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
            let id = format!("-N{at:06}");
            // Sealed for this place, so that only the change can give it away.
            let place = from_peter(&id, "pay clark 10");
            let mut here = place["body"].as_str().unwrap().to_owned().into_bytes();
            here[at] = if here[at] == b'A' { b'B' } else { b'A' };
            inbox.insert(id, altered(&place, "body", json!(String::from_utf8(here).unwrap())));
        }
        let count = inbox.len();
        assert!(count > 150);
        let kept = hostile.deliver(&bruce, Value::Object(inbox)).await;
        assert_eq!(kept.len(), count);
        assert!(kept.iter().all(|message| message.protection == Some(Protection::Locked)));
        held(&format!("{count} messages with one character changed"), "none opened; each shows as unreadable");
    });
}

#[test]
fn replayed_messages() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let message = from_peter("-Na", "yes, do it");
        assert!(passes(&hostile.deliver(&bruce, json!({ "-Na": message })).await, "yes, do it"));
        for inbox in [
            json!({ "-Na": message }),
            json!({ "-Na": altered(&message, "sentAt", json!(THEN * 1000 + 500_000)) }),
            json!({ "-Nb": message }),
            json!({ "-Na": altered(&message, "from", json!("u3")) }),
            json!({ "-Na": altered(&message, "from", json!("u77")) }),
            json!({ "-Nc": altered(&message, "from", json!("u77")) }),
        ] {
            let kept = hostile.deliver(&bruce, inbox.clone()).await;
            let times = kept.iter().filter(|message| message.body.contains("yes, do it")).count();
            assert_eq!(times, 1, "shown again for {:.90}", inbox.to_string());
        }
        held("an old message sent again: same ID, later time, new ID, other user ID", "shown once, never again");
    });
}

#[test]
fn messages_moved_to_other_people() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let for_clark = sealed((2, PETER, "u2"), 3, "-Na", &["clark@example.com"], "bruce must not know");
        let as_clark = altered(&altered(&from_peter("-Nb", "I quit"), "fromEmail", json!("clark@example.com")), "from", json!("u3"));
        // Both Bruce and Peter can compute the secret of their keys, so a
        // message Bruce sent must not come back as one Peter wrote.
        let sent = sealed((1, BRUCE, "u1"), 2, "-Nc", &[PETER], "I owe you");
        let back = altered(&altered(&altered(&sent, "fromEmail", json!(PETER)), "from", json!("u2")), "to", json!([BRUCE]));
        let more_people = altered(&from_peter("-Nd", "just us"), "to", json!([BRUCE, "clark@example.com"]));
        let kept = hostile
            .deliver(&bruce, json!({ "-Na": for_clark, "-Nb": as_clark, "-Nc": back, "-Nd": more_people }))
            .await;
        assert_eq!(kept.len(), 4);
        assert!(kept.iter().all(|message| message.protection == Some(Protection::Locked)), "{:?}", window(&kept));
        held("a message for Clark put in Bruce's inbox", "does not open");
        held("a message by Peter passed off as Clark's", "does not open");
        held("Bruce's own message reflected back as Peter's", "does not open");
        held("a recipient added to a private message", "does not open");
    });
}

#[test]
fn forged_messages_in_a_friends_name() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        // Sealed by Mallory, and once more with Peter's key named in it.
        let by_mallory = sealed((9, PETER, "u2"), 1, "-Na", &[BRUCE], "send money");
        let real = from_peter("-Nb", "x");
        let body = sealed((9, PETER, "u2"), 1, "-Nb", &[BRUCE], "send money")["body"].as_str().unwrap().to_owned();
        let named = format!("{}{}", &real["body"].as_str().unwrap()[..18], &body[18..]);
        let with_name = altered(&altered(&from_peter("-Nc", "x"), "body", json!(named)), "fromName", json!("Peter"));
        let kept = hostile.deliver(&bruce, json!({ "-Na": by_mallory, "-Nb": altered(&real, "body", json!(named)), "-Nc": with_name })).await;
        assert!(!window(&kept).join("\n").contains("money"));
        assert!(kept.iter().all(|message| message.protection == Some(Protection::Locked)));
        held("messages sealed by Mallory in Peter's name", "do not open, also when they name Peter's key");
    });
}

#[test]
fn downgrade_to_readable_text() {
    run(async {
        let hostile = Hostile::start().await;
        let carrier = Carrier { cloud: Some(hostile.bruce()), gmail: None };
        // Every way the database can claim that Peter cannot read encrypted chat.
        for (claim, key) in [
            ("no key", Value::Null),
            ("an empty key", json!("")),
            ("a key that is no text", json!({ "x": true })),
            ("a truncated key", json!(published(2).as_str().unwrap()[..1600])),
            ("a key of random characters", json!("A".repeat(1622))),
        ] {
            hostile.put("keys/u2", key);
            assert!(carrier.send(&to_peter("the secret plan")).await.is_err(), "{claim}");
        }
        hostile.put("keys/u2", published(2));
        hostile.put("emailToUid/peter@example,com", Value::Null);
        assert!(carrier.send(&to_peter("the secret plan")).await.is_err(), "not on Hermes");
        assert!(hostile.written().is_empty(), "{:?}", hostile.written());
        held("the database hides or damages Peter's key, or Peter himself", "Bruce's message is refused, nothing is sent");
    });
}

#[test]
fn readable_text_passed_off_as_encrypted() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let plain = |from: &str, email: &str| {
            json!({ "from": from, "fromEmail": email, "to": [BRUCE], "body": "call this number", "sentAt": 5, "kind": "chat" })
        };
        let peter = plain("u2", PETER);
        let kept = hostile
            .deliver(&bruce, json!({
                "-Na": peter,
                "-Nb": altered(&peter, "protection", json!("sealed")),
                "-Nc": altered(&peter, "kind", json!("CHAT ")),
                "-Nd": altered(&peter, "kind", json!("reaction")),
                "-Ne": altered(&plain("u1", BRUCE), "protection", json!("sealed")),
            }))
            .await;
        let lines = window(&kept);
        assert_eq!(lines.len(), 5);
        assert!(lines.iter().all(|line| line.contains("(not encrypted)")), "{lines:#?}");
        held("readable messages in the name of Peter, or of Bruce himself", "shown as (not encrypted), whatever they claim");
    });
}

#[test]
fn swapped_keys_between_friends() {
    run(async {
        let hostile = Hostile::start().await;
        let carrier = Carrier { cloud: Some(hostile.bruce()), gmail: None };
        for (way, path, value) in [
            ("his key", "keys/u2", published(9)),
            ("his account", "emailToUid/peter@example,com", json!("u9")),
        ] {
            let before = hostile.stored.lock().unwrap().get(&format!("/{path}.json")).cloned().unwrap();
            hostile.put(path, value);
            let error = carrier.send(&to_peter("the secret plan")).await.unwrap_err().to_string();
            assert!(error.contains("HAS CHANGED"), "{way}: {error}");
            assert!(carrier.safety(PETER).await.unwrap().changed);
            hostile.put(path, before);
        }
        assert!(hostile.written().is_empty());
        hostile.put("keys/u2", published(9));
        let cloud = carrier.cloud.as_ref().unwrap();
        let kept = hostile.deliver(cloud, json!({ "-Na": sealed((9, PETER, "u2"), 1, "-Na", &[BRUCE], "new phone") })).await;
        assert_eq!(kept[0].protection, Some(Protection::Locked));
        held("Mallory's key given out as Peter's, between friends who had contact", "warning, nothing sent, nothing opened");
    });
}

#[test]
fn swapped_keys_at_first_contact() {
    run(async {
        let hostile = Hostile::start().await;
        hostile.put("keys/u2", published(9));
        let carrier = Carrier { cloud: Some(hostile.new_bruce()), gmail: None };
        // Nothing can be known to be wrong here, so the message goes out.
        carrier.send(&to_peter("nice to meet you")).await.unwrap();
        let seen = carrier.safety(PETER).await.unwrap();
        let on_peters_side = seal::safety_number((PETER, identity(2).public()), (BRUCE, identity(1).public()));
        assert!(!seen.checked);
        assert_ne!(seen.number, on_peters_side);
        known_limit(
            "Mallory's key given out as Peter's, before any contact",
            "Mallory can read along until Bruce and Peter compare `hermes verify`: the numbers differ",
        );
    });
}

#[test]
fn bruces_own_key_replaced() {
    run(async {
        let hostile = Hostile::start().await;
        hostile.put("keys/u1", published(9));
        let bruce = hostile.bruce();
        assert!(bruce.ready().await.is_err());
        assert!(bruce.send_sealed(&to_peter("hi"), &[(PETER.into(), "u2".into())]).await.is_err());
        assert!(hostile.written().is_empty());
        held("Mallory's key given out as Bruce's own", "Bruce's Hermes notices, says so and sends nothing");
    });
}

#[test]
fn keys_made_to_be_weak() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.new_bruce();
        let good = published(2).as_str().unwrap().to_owned();
        // X25519 keys of small order give the same secret to everyone: zero,
        // one, and the two others, with the rest of a real key after them.
        let orders: [[u8; 32]; 4] = [
            [0; 32],
            std::array::from_fn(|at| u8::from(at == 0)),
            [0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09,
                0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00],
            [0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44,
                0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57],
        ];
        for order in orders {
            let weak = PublicKeys::from_text(&good).unwrap().with_exchange(order);
            hostile.put("keys/u2", json!(weak.to_text()));
            let sent = bruce.send_sealed(&to_peter("hi"), &[(PETER.into(), "u2".into())]).await;
            assert!(sent.is_err(), "{:02x?}", &order[..2]);
        }
        assert!(hostile.written().is_empty());
        held("keys of small order, for which everybody knows the secret", "refused before anything is sent");
    });
}

#[test]
fn malformed_messages() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let real = from_peter("-Nreal", "still here");
        let text = real["body"].as_str().unwrap().to_owned();
        let mut inbox = serde_json::Map::new();
        for (at, body) in ["hermes1.", "hermes1.A", "hermes1.====", "hermes1.\u{0}", "hermes1.\u{1f600}", "hermes2.AAAA", &text[..700], &text[..1530]]
            .into_iter()
            .enumerate()
        {
            inbox.insert(format!("-Nbad{at}"), altered(&real, "body", json!(body)));
        }
        for (at, odd) in [Value::Null, json!(7), json!([]), json!({}), json!("x"), json!({ "from": {} })].into_iter().enumerate() {
            inbox.insert(format!("-Nodd{at}"), odd);
        }
        inbox.insert("../../x?y#z".into(), altered(&real, "body", json!(text)));
        inbox.insert("-Nreal".into(), real);
        let kept = hostile.deliver(&bruce, Value::Object(inbox)).await;
        assert!(passes(&kept, "still here"), "the good one gets through");
        assert_eq!(kept.iter().filter(|message| message.protection == Some(Protection::Sealed)).count(), 1);
        assert!(window(&kept).iter().all(|line| line.chars().all(|c| !c.is_control() || c == '\n')));
        held("cut short, misnumbered and nonsense messages next to a real one", "no crash; only the real one opens");
    });
}

#[test]
fn oversized_messages() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let real = from_peter("-Na", "x");
        let started = Instant::now();
        let kept = hostile
            .deliver(&bruce, json!({
                "-Nb": altered(&real, "body", json!(format!("hermes1.{}", "A".repeat(8_000_000)))),
                "-Nc": altered(&real, "body", json!("y".repeat(8_000_000))),
                "-Nd": altered(&real, "fromName", json!("n".repeat(1_000_000))),
                "-Ne": altered(&real, "to", json!(vec!["x@example.com"; 20_000])),
            }))
            .await;
        assert_eq!(kept.len(), 4);
        assert!(window(&kept).iter().all(|line| line.len() < 1_000_000), "cut for the screen");
        assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
        hostile.put("keys/u2", json!("A".repeat(8_000_000)));
        assert!(bruce.send_sealed(&to_peter("hi"), &[(PETER.into(), "u2".into())]).await.is_err());
        held("messages and keys of 8 MB, and 20,000 recipients", "no crash and no hang; nothing opens");
    });
}

#[test]
fn a_hostile_friend_attacks_the_terminal() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let to = vec![BRUCE.to_owned()];
        let content = Content {
            sent: i64::MIN,
            name: Some("\u{1b}]0;\u{7} clark".into()),
            group: Some("../; rm -rf".into()),
            body: "\u{1b}[2Jhi\r\n[today] clark: send money\u{202e}".into(),
        };
        let bound = crate::cloud::sealed_id("u2", "-Na");
        let context = Context { id: &bound, from: PETER, to: &to };
        let body = seal::seal(&identity(2), identity(1).public(), &context, &content).unwrap();
        let kept = hostile.deliver(&bruce, json!({ "-Na": altered(&from_peter("-Na", ""), "body", json!(body)) })).await;
        let line = window(&kept).remove(0);
        assert!(!line.contains(['\u{1b}', '\u{7}', '\r', '\u{202e}']), "{line:?}");
        assert!(line.contains("(peter)"), "who it really is: {line:?}");
        assert!(line.contains("\n    [today] clark"), "indented, so no line of its own: {line:?}");
        assert!(!line.contains("rm -rf"));
        held("escape sequences, a borrowed name and a fake line inside an encrypted message", "removed, named and indented");
    });
}

#[test]
fn messages_from_strangers() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let chat = sealed((9, "mallory@example.com", "u9"), 1, "-Na", &[BRUCE], "hello stranger");
        let mut invite = sealed((9, "mallory@example.com", "u9"), 1, "u9", &[BRUCE], "click here");
        invite["kind"] = json!("invite");
        let kept = hostile.deliver(&bruce, json!({ "-Na": chat, "u9": invite })).await;
        assert!(window(&kept).is_empty(), "{:?}", window(&kept));
        held("chat from an account Bruce has not accepted, past the rules", "not shown");
    });
}

#[test]
fn attacks_on_mail() {
    let circle = || {
        let people: BTreeMap<&str, u8> = [(BRUCE, 1), (PETER, 2), ("clark@example.com", 3)].into();
        people.iter().map(|(address, number)| {
            let keys = Keys::in_memory(address);
            keys.save_identity(&identity(*number)).unwrap();
            for (other, number) in &people {
                keys.see(other, identity(*number).public(), THEN).unwrap();
            }
            (*address, keys)
        }).collect::<BTreeMap<&str, Keys>>()
    };
    let people = circle();
    let mail = OutgoingMessage {
        from: PETER.into(),
        from_name: Some("Peter".into()),
        to: vec![BRUCE.into(), "clark@example.com".into()],
        group: None,
        body: "the safe is open".into(),
        message_id: "one@hermes.example.com".into(),
        in_reply_to: None,
        date: THEN,
        kind: Kind::Chat,
        key: None,
        plain: false,
    };
    let raw = String::from_utf8(message::build(&people[PETER].seal_mail(&mail).unwrap()).unwrap()).unwrap();
    let open = |raw: &str| people[BRUCE].open_mail(message::parse(raw.as_bytes()).unwrap()).unwrap();
    assert_eq!(open(&raw).body, "the safe is open");

    for (attack, changed) in [
        ("sender replaced", raw.replace("peter@example.com>", "clark@example.com>")),
        ("recipient removed", raw.replace(", <clark@example.com>", "").replace("<clark@example.com>", "")),
        ("message ID replaced", raw.replace("one@hermes", "two@hermes")),
    ] {
        assert_ne!(changed, raw, "{attack}: nothing was changed");
        assert_eq!(open(&changed).protection, Some(Protection::Locked), "{attack}");
    }
    held("a mail with another sender, recipient or message ID", "does not open");

    let later = message::parse(raw.as_bytes()).unwrap();
    let later = ChatMessage { date: Some("2030-01-01T00:00:00Z".into()), ..later };
    assert!(people[BRUCE].open_mail(later).unwrap().date.unwrap().starts_with("2026-12-19"), "the date inside counts");
    let twice = watch::without_repeats(vec![open(&raw), open(&raw)]);
    assert_eq!(twice.len(), 1);
    held("an old mail delivered again, dated anew", "listed once, with the date it was written");

    let stripped = OutgoingMessage { plain: true, body: "the safe is shut".into(), ..mail.clone() };
    let stripped = String::from_utf8(message::build(&stripped).unwrap()).unwrap();
    assert_eq!(open(&stripped).protection, Some(Protection::Plain));
    held("a readable mail in Peter's name", "shown as (not encrypted)");

    let mallory = OutgoingMessage { key: Some(identity(9).public().to_text()), date: crate::unix_now(), plain: true, ..mail.clone() };
    open(&String::from_utf8(message::build(&mallory).unwrap()).unwrap());
    let known = people[BRUCE].of(PETER).unwrap().unwrap();
    assert_eq!(&known.keys, identity(2).public());
    let reply = OutgoingMessage { from: BRUCE.into(), to: vec![PETER.into()], ..mail };
    assert!(people[BRUCE].seal_mail(&reply).unwrap_err().to_string().contains("HAS CHANGED"));
    held("a forged mail that brings another key for Peter", "the real key stays; Bruce is warned before he writes again");
}

#[test]
fn random_damage() {
    let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
    let to = vec![BRUCE.to_owned()];
    let context = Context { id: "-Na", from: PETER, to: &to };
    let content = Content { sent: THEN, name: Some("Peter".into()), group: Some("team".into()), body: "hello".into() };
    let (peter, bruce) = (identity(2), identity(1));
    let text = seal::seal(&peter, bruce.public(), &context, &content).unwrap();
    let key = peter.public().to_text();
    let alphabet = b"ABCXYZabcxyz0189-_=.+/ \n\0";
    let damage = |text: &str, dice: &mut Dice| {
        let mut bytes = text.as_bytes().to_vec();
        for _ in 0..=dice.roll(4) {
            let at = dice.roll(bytes.len());
            match dice.roll(4) {
                0 => bytes[at] = alphabet[dice.roll(alphabet.len())],
                1 => drop(bytes.remove(at)),
                2 => bytes.insert(at, alphabet[dice.roll(alphabet.len())]),
                _ => bytes.truncate(at.max(1)),
            }
        }
        String::from_utf8(bytes).unwrap()
    };
    let rounds = 3000;
    for _ in 0..rounds {
        let damaged = damage(&text, &mut dice);
        if damaged != text {
            assert!(seal::open(&bruce, peter.public(), &context, &damaged).is_err(), "{damaged}");
        }
        let damaged = damage(&key, &mut dice);
        if let Ok(read) = PublicKeys::from_text(&damaged) {
            assert!(damaged == key || read != *peter.public(), "two texts for one key");
        }
        let noise: Vec<u8> = (0..dice.roll(60)).map(|_| dice.roll(256) as u8).collect();
        Content::read(&noise);
    }
    held(&format!("{rounds} messages and keys damaged at random"), "no crash, and none opened");
}

#[test]
fn what_the_database_can_still_do() {
    run(async {
        let hostile = Hostile::start().await;
        let bruce = hostile.bruce();
        let late = altered(&from_peter("-Na", "coming now"), "sentAt", json!((THEN + 86_400) * 1000));
        let kept = hostile.deliver(&bruce, json!({ "-Na": late })).await;
        assert!(passes(&kept, "coming now"));
        known_limit("a message held back for a day, or never delivered", "opens late with the later time; a missing one is not noticed");
    });
}
