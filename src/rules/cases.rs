//! What the security rules must allow and refuse.
//!
//! The people: `alice` and `bob` have accepted each other. `carol` has
//! accepted nobody and nobody has accepted her, so she is a stranger. So is
//! `erin`, whose invitation waits in `bob`'s inbox.

use serde_json::{Value, json};

use super::engine::{Database, Reading, Rules};

/// The server's time, in milliseconds since 1970.
pub const NOW: u64 = 1_797_600_000_000;
/// A message ID of the form Hermes makes, not in the fixture.
pub const NEW_ID: &str = "-OabcDEF123_-xyzXYZ0";
/// The message from `alice` that is in `bob`'s inbox and her sent folder.
const OLD_ID: &str = "-Oold0000000000000AA";
/// A message stored before the rules asked for a form of ID.
const ODD_ID: &str = "zz?any id";

/// One thing somebody tries.
pub enum Op {
    Read(String),
    /// Paths and their new values, written together.
    Write(Vec<(String, Value)>),
}

impl Op {
    pub fn allowed(&self, rules: &Rules, database: &Database, auth: &Value, reading: Reading) -> bool {
        match self {
            Op::Read(path) => rules.can_read(database, auth, NOW, path, reading),
            Op::Write(writes) => rules.write(database, auth, NOW, writes, reading).is_some(),
        }
    }
}

pub struct Case {
    pub name: String,
    pub allowed: bool,
    auth: Value,
    op: Op,
}

impl Case {
    /// Whether `rules` answer as the case says they must.
    pub fn is_met(&self, rules: &Rules, database: &Database, reading: Reading) -> bool {
        self.op.allowed(rules, database, &self.auth, reading) == self.allowed
    }
}

/// The sign-in of `uid`, whose address is `<uid>@example.com`.
pub fn user(uid: &str) -> Value {
    with_email(uid, &format!("{uid}@example.com"))
}

fn with_email(uid: &str, email: &str) -> Value {
    json!({ "uid": uid, "token": { "email": email, "email_verified": true } })
}

fn unverified(uid: &str) -> Value {
    let mut auth = user(uid);
    auth["token"]["email_verified"] = json!(false);
    auth
}

/// A chat message from `uid` to `bob`, as the client writes it.
pub fn message(uid: &str) -> Value {
    json!({
        "from": uid, "fromEmail": format!("{uid}@example.com"), "fromName": "A Name", "to": ["bob@example.com"],
        "group": "team", "body": "hello", "sentAt": { ".sv": "timestamp" }, "kind": "chat",
    })
}

/// An invitation from `uid` to `bob`, as the client writes it.
fn invitation(uid: &str) -> Value {
    without(&with(&message(uid), "kind", json!("invite")), "group")
}

fn with(message: &Value, field: &str, value: Value) -> Value {
    let mut changed = message.clone();
    changed[field] = value;
    changed
}

fn without(message: &Value, field: &str) -> Value {
    let mut changed = message.clone();
    changed.as_object_mut().unwrap().remove(field);
    changed
}

/// The database every case starts from.
pub fn fixture() -> Database {
    let stored = with(&message("alice"), "sentAt", json!(NOW - 1000));
    let to_alice = with(&message("bob"), "sentAt", json!(NOW - 1000));
    let waiting = with(&invitation("erin"), "sentAt", json!(NOW - 1000));
    Database::from_json(
        &json!({
            "emailToUid": { "alice@example,com": "alice", "bob@example,com": "bob" },
            "keys": { "bob": "B".repeat(1622) },
            "contacts": { "alice": { "bob": true }, "bob": { "alice": true, "dave": false } },
            "inbox": { "bob": { OLD_ID: stored, ODD_ID: stored, "erin": waiting }, "alice": { OLD_ID: to_alice } },
            "sent": { "alice": { OLD_ID: stored, ODD_ID: stored } },
        }),
        NOW,
    )
}

#[derive(Default)]
struct Table(Vec<Case>);

impl Table {
    fn add(&mut self, allowed: bool, name: impl Into<String>, auth: Value, op: Op) {
        self.0.push(Case { name: name.into(), allowed, auth, op });
    }

    fn read(&mut self, allowed: bool, name: impl Into<String>, auth: Value, path: &str) {
        self.add(allowed, name, auth, Op::Read(path.to_owned()));
    }

    fn write(&mut self, allowed: bool, name: impl Into<String>, auth: Value, path: &str, value: Value) {
        self.add(allowed, name, auth, Op::Write(vec![(path.to_owned(), value)]));
    }

    /// Tries `value` as a message of `alice` both in `bob`'s inbox and in her
    /// own sent folder, where the same checks apply.
    fn stored(&mut self, allowed: bool, name: &str, value: Value) {
        for folder in ["inbox/bob", "sent/alice"] {
            self.write(allowed, format!("{folder}: {name}"), user("alice"), &format!("{folder}/{NEW_ID}"), value.clone());
        }
    }
}

/// Every case.
pub fn all() -> Vec<Case> {
    let mut table = Table::default();
    reading(&mut table);
    elsewhere(&mut table);
    addresses(&mut table);
    keys(&mut table);
    contacts(&mut table);
    delivery(&mut table);
    changing_and_deleting(&mut table);
    fields(&mut table);
    recipients(&mut table);
    invitations(&mut table);
    by_field(&mut table);
    table.0
}

fn reading(table: &mut Table) {
    for folder in ["inbox", "sent", "contacts"] {
        let own = format!("{folder}/alice");
        table.read(true, format!("the owner reads {own}"), user("alice"), &own);
        table.read(true, format!("the owner reads inside {own}"), user("alice"), &format!("{own}/{OLD_ID}"));
        table.read(false, format!("a friend reads {own}"), user("bob"), &own);
        table.read(false, format!("a friend reads inside {own}"), user("bob"), &format!("{own}/{OLD_ID}"));
        table.read(false, format!("a stranger reads {own}"), user("carol"), &own);
        table.read(false, format!("nobody signed in reads {own}"), Value::Null, &own);
        // Someone who opened an account for an address before its owner keeps
        // an unverified token for up to an hour after the owner takes over.
        table.read(false, format!("the owner, unverified, reads {own}"), unverified("alice"), &own);
        table.read(false, format!("all of {folder} at once"), user("alice"), folder);
    }
    table.read(true, "looking up one address", user("carol"), "emailToUid/bob@example,com");
    table.read(true, "looking up an address nobody has", user("carol"), "emailToUid/x@example,com");
    table.read(false, "looking up an address unverified", unverified("carol"), "emailToUid/bob@example,com");
    table.read(false, "looking up an address without signing in", Value::Null, "emailToUid/bob@example,com");
    table.read(false, "listing every address", user("alice"), "emailToUid");
    table.read(false, "reading the whole database", user("alice"), "");
    table.read(false, "reading an unknown folder", user("alice"), "users/alice");
    let no_claim = json!({ "uid": "alice", "token": { "email": "alice@example.com" } });
    table.read(false, "a sign-in that does not say it is verified", no_claim.clone(), "inbox/alice");
    let text_claim = json!({ "uid": "alice", "token": { "email": "alice@example.com", "email_verified": "true" } });
    table.read(false, "a sign-in verified in text only", text_claim, "inbox/alice");
}

fn elsewhere(table: &mut Table) {
    for path in ["", "users/alice", "admin", "inbox", "sent", "contacts", "emailToUid", "inbox/bob", "sent/alice"] {
        table.write(false, format!("writing at /{path}"), user("alice"), path, json!({ "x": true }));
        table.write(false, format!("deleting /{path}"), user("alice"), path, Value::Null);
    }
    for path in ["inbox/alice", "emailToUid", "inbox/bob", "sent/alice"] {
        table.write(false, format!("a plain value in place of /{path}"), user("alice"), path, json!("x"));
    }
    let map = json!({ NEW_ID: message("alice") });
    table.write(false, "a message written as a whole inbox", user("alice"), "inbox/bob", map.clone());
    table.write(false, "a message written as a whole sent folder", user("alice"), "sent/alice", map);
}

fn addresses(table: &mut Table) {
    let own = "emailToUid/alice@example,com";
    let new = "emailToUid/new@example,com";
    table.write(true, "registering a new address", user("new"), new, json!("new"));
    table.write(true, "registering again", user("alice"), own, json!("alice"));
    table.write(true, "registering with capitals in the sign-in", with_email("alice", "Alice@Example.com"), own, json!("alice"));
    let dotted = with_email("d1", "a.b.c@mail.example.com");
    table.write(true, "registering an address with many dots", dotted, "emailToUid/a,b,c@mail,example,com", json!("d1"));
    let marks = with_email("m1", "o'neil_x-1%a@ex-ample.com");
    table.write(true, "registering an address with marks", marks, "emailToUid/o'neil_x-1%a@ex-ample,com", json!("m1"));
    // After an account was deleted and made again, the address has a new uid.
    table.write(true, "taking over one's own old entry", with_email("alice2", "alice@example.com"), own, json!("alice2"));
    table.write(true, "deleting one's own entry", user("alice"), own, Value::Null);

    table.write(false, "registering someone else's address", user("carol"), own, json!("carol"));
    table.write(false, "registering an address nobody has", user("carol"), new, json!("carol"));
    table.write(false, "deleting someone else's entry", user("carol"), own, Value::Null);
    table.write(false, "registering another user's uid", user("alice"), own, json!("bob"));
    table.write(false, "registering unverified", unverified("new"), new, json!("new"));
    table.write(false, "registering without signing in", Value::Null, new, json!("new"));
    table.write(false, "deleting an entry unverified", unverified("alice"), own, Value::Null);
    for value in [json!(true), json!(7), json!(["alice"]), json!({ "uid": "alice" }), json!("")] {
        table.write(false, format!("registering {value} as a uid"), user("alice"), own, value);
    }
    table.write(false, "registering below an entry", user("alice"), &format!("{own}/x"), json!("alice"));
    table.write(false, "a priority on an entry", user("alice"), own, json!({ ".value": "alice", ".priority": "x" }));
    // A comma stands for a dot in a key, so these two would share one entry.
    let comma = with_email("carol", "alice@example,com");
    table.write(false, "an address with a comma for a dot", comma, own, json!("carol"));
    // U+212A, the Kelvin sign, is `k` in lower case.
    let kelvin = with_email("carol", "\u{212a}im@example.com");
    table.write(false, "an address that becomes another in lower case", kelvin, "emailToUid/kim@example,com", json!("carol"));
    let tail = with_email("carol", "x\u{e9}@example.com");
    table.write(false, "an address that is not plain ASCII", tail, "emailToUid/x\u{e9}@example,com", json!("carol"));
    let no_email = json!({ "uid": "carol", "token": { "email_verified": true } });
    table.write(false, "registering without an address", no_email, new, json!("carol"));
}

/// Public keys, which everyone may read and only their owner may write.
fn keys(table: &mut Table) {
    let key = "aZ09_-".repeat(271)[..1622].to_owned();
    table.read(true, "reading someone's key", user("carol"), "keys/bob");
    table.read(false, "reading a key unverified", unverified("carol"), "keys/bob");
    table.read(false, "reading a key without signing in", Value::Null, "keys/bob");
    table.read(false, "listing every key", user("alice"), "keys");
    table.write(true, "publishing one's key", user("alice"), "keys/alice", json!(key));
    table.write(true, "replacing one's key", user("bob"), "keys/bob", json!(key));
    table.write(true, "deleting one's key", user("bob"), "keys/bob", Value::Null);
    table.write(false, "publishing a key for someone else", user("carol"), "keys/alice", json!(key));
    table.write(false, "replacing a friend's key", user("alice"), "keys/bob", json!(key));
    table.write(false, "deleting a friend's key", user("alice"), "keys/bob", Value::Null);
    table.write(false, "publishing a key unverified", unverified("alice"), "keys/alice", json!(key));
    table.write(false, "publishing a key without signing in", Value::Null, "keys/alice", json!(key));
    table.write(false, "a key one too short", user("alice"), "keys/alice", json!(key[1..]));
    table.write(false, "a key one too long", user("alice"), "keys/alice", json!(format!("{key}A")));
    for (what, odd) in [("a plus sign at the start", format!("+{}", &key[1..])), ("a slash at the end", format!("{}/", &key[1..])),
        ("a line break at the end", format!("{}\n", &key[1..]))] {
        table.write(false, format!("a key with {what}"), user("alice"), "keys/alice", json!(odd));
    }
    for value in [json!(true), json!(1622), json!({ "x": key }), json!([key])] {
        table.write(false, format!("{value:.30} as a key"), user("alice"), "keys/alice", value.clone());
    }
    table.write(false, "a priority on a key", user("alice"), "keys/alice", json!({ ".value": key, ".priority": "x" }));
    table.write(false, "something below a key", user("alice"), "keys/alice/x", json!(key));
}

fn contacts(table: &mut Table) {
    table.write(true, "accepting someone", user("alice"), "contacts/alice/carol", json!(true));
    table.write(true, "accepting someone again", user("alice"), "contacts/alice/bob", json!(true));
    table.write(true, "withdrawing an acceptance", user("alice"), "contacts/alice/bob", Value::Null);
    table.write(true, "withdrawing one of several", user("bob"), "contacts/bob/alice", Value::Null);
    table.write(true, "deleting all one's contacts", user("alice"), "contacts/alice", Value::Null);
    let longest = "a".repeat(128);
    table.write(true, "accepting the longest uid", user("alice"), &format!("contacts/alice/{longest}"), json!(true));
    let real = "Zk3vQ0aBcD9eFgH1iJkL2mNoPq45";
    table.write(true, "accepting a uid as Firebase makes them", user("alice"), &format!("contacts/alice/{real}"), json!(true));

    table.write(false, "getting oneself accepted", user("carol"), "contacts/bob/carol", json!(true));
    table.write(false, "breaking up two others", user("carol"), "contacts/bob/alice", Value::Null);
    table.write(false, "deleting someone's contacts", user("carol"), "contacts/bob", Value::Null);
    table.write(false, "accepting unverified", unverified("alice"), "contacts/alice/carol", json!(true));
    table.write(false, "withdrawing unverified", unverified("bob"), "contacts/bob/alice", Value::Null);
    table.write(false, "deleting contacts unverified", unverified("alice"), "contacts/alice", Value::Null);
    table.write(false, "accepting without signing in", Value::Null, "contacts/alice/carol", json!(true));
    for value in [json!(false), json!("true"), json!(1), json!([true]), json!({ "x": true })] {
        table.write(false, format!("accepting with {value}"), user("alice"), "contacts/alice/carol", value);
    }
    table.write(false, "a value in place of all contacts", user("alice"), "contacts/alice", json!("x"));
    table.write(false, "replacing all contacts at once", user("alice"), "contacts/alice", json!({ "carol": true }));
    table.write(false, "something below a contact", user("alice"), "contacts/alice/bob/note", json!(true));
    let priority = json!({ ".value": true, ".priority": "x" });
    table.write(false, "a priority on a contact", user("alice"), "contacts/alice/carol", priority);
    for (name, key) in [("too long", "a".repeat(129)), ("with a space", "a b".into()), ("with a mark", "carol-".into()),
        ("starting with a mark", "-carol".into())] {
        table.write(false, format!("accepting a uid {name}"), user("alice"), &format!("contacts/alice/{key}"), json!(true));
    }
}

/// Who may put a message where.
fn delivery(table: &mut Table) {
    let inbox = format!("inbox/bob/{NEW_ID}");
    let sent = format!("sent/alice/{NEW_ID}");
    let chat = message("alice");
    let fan_out = vec![(inbox.clone(), chat.clone()), (sent.clone(), chat.clone())];
    table.add(true, "a friend's message with its sent copy", user("alice"), Op::Write(fan_out.clone()));
    let capitals = with_email("alice", "Alice@Example.COM");
    table.write(true, "a sign-in with capitals in the address", capitals, &inbox, chat.clone());
    table.write(true, "a friend's acceptance", user("alice"), &inbox, with(&chat, "kind", json!("accept")));

    table.write(false, "a stranger's message", user("carol"), &inbox, message("carol"));
    table.write(false, "a stranger's acceptance", user("carol"), &inbox, with(&message("carol"), "kind", json!("accept")));
    table.write(false, "a message from someone once accepted", user("dave"), &inbox, message("dave"));
    table.write(false, "a message without signing in", Value::Null, &inbox, chat.clone());
    table.write(false, "a message from an unverified friend", unverified("alice"), &inbox, chat.clone());
    table.write(false, "a message to nowhere", user("alice"), &format!("inbox/nobody/{NEW_ID}"), chat.clone());
    let strangers = vec![(inbox.clone(), chat.clone()), (format!("inbox/carol/{NEW_ID}"), chat.clone())];
    table.add(false, "one friend and one who has not accepted", user("alice"), Op::Write(strangers));
    // The acceptance must be there already, whoever writes it.
    let both = vec![("contacts/bob/carol".to_owned(), json!(true)), (inbox.clone(), message("carol"))];
    table.add(false, "a stranger accepting themselves while writing", user("carol"), Op::Write(both));
    table.write(false, "a copy in someone else's sent folder", user("bob"), &sent, message("bob"));
    table.write(false, "a sent copy forged for someone else", user("bob"), &sent, chat.clone());
    table.write(false, "a sent copy written unverified", unverified("alice"), &sent, chat.clone());
    table.write(false, "a sent copy without signing in", Value::Null, &sent, chat.clone());

    table.stored(false, "someone else's uid", with(&chat, "from", json!("bob")));
    table.stored(false, "someone else's address", with(&chat, "fromEmail", json!("bob@example.com")));
    table.stored(false, "one's own address in capitals", with(&chat, "fromEmail", json!("Alice@example.com")));
    for (name, email, shown) in [("a Kelvin sign", "\u{212a}im@example.com", "kim@example.com"),
        ("a comma", "a,b@example.com", "a,b@example.com"), ("a letter past ASCII at the end", "a@example.co\u{e9}", "a@example.co\u{e9}"),
        ("a letter past ASCII at the start", "\u{e9}a@example.com", "\u{e9}a@example.com")] {
        for path in [&inbox, &sent] {
            let altered = with(&chat, "fromEmail", json!(shown));
            table.write(false, format!("{path}: a sender address with {name}"), with_email("alice", email), path, altered);
        }
    }

    // Other people pick the ID, and the client sorts by it.
    for folder in ["inbox/bob", "sent/alice"] {
        for (name, id) in [
            ("that sorts after all others", "zzzzzzzzzzzzzzzzzzzz".to_owned()),
            ("without the leading dash", "Oabc0000000000000000".into()),
            ("one shorter", NEW_ID[..19].into()),
            ("one longer", format!("{NEW_ID}A")),
            ("one longer at the front", format!("A{NEW_ID}")),
            ("with a space", "-Oabc 00000000000000".into()),
            ("with a question mark", "-Oabc?00000000000000".into()),
            ("past ASCII", "-Oabc\u{e9}00000000000000".into()),
            ("very long", format!("-{}", "a".repeat(700))),
        ] {
            table.write(false, format!("{folder}: an ID {name}"), user("alice"), &format!("{folder}/{id}"), chat.clone());
        }
        table.write(true, format!("{folder}: the lowest ID"), user("alice"), &format!("{folder}/--------------------"), chat.clone());
        table.write(true, format!("{folder}: the highest ID"), user("alice"), &format!("{folder}/-zzzzzzzzzzzzzzzzzzz"), chat.clone());
    }
}

fn changing_and_deleting(table: &mut Table) {
    let inbox = format!("inbox/bob/{OLD_ID}");
    let sent = format!("sent/alice/{OLD_ID}");
    table.write(true, "the owner deletes a received message", user("bob"), &inbox, Value::Null);
    table.write(true, "the owner deletes a received message with an old ID", user("bob"), &format!("inbox/bob/{ODD_ID}"), Value::Null);
    table.write(true, "the owner deletes a sent copy", user("alice"), &sent, Value::Null);
    table.write(true, "the owner deletes a sent copy with an old ID", user("alice"), &format!("sent/alice/{ODD_ID}"), Value::Null);

    table.write(false, "the sender takes a message back", user("alice"), &inbox, Value::Null);
    table.write(false, "a stranger deletes a message", user("carol"), &inbox, Value::Null);
    table.write(false, "someone deletes another's sent copy", user("bob"), &sent, Value::Null);
    table.write(false, "the owner deletes a message unverified", unverified("bob"), &inbox, Value::Null);
    table.write(false, "the owner deletes a sent copy unverified", unverified("alice"), &sent, Value::Null);
    table.write(false, "deleting without signing in", Value::Null, &inbox, Value::Null);

    table.write(false, "the sender replaces a message", user("alice"), &inbox, with(&message("alice"), "body", json!("edited")));
    table.write(false, "the sender turns a message into an invitation", user("alice"), &inbox, invitation("alice"));
    table.write(false, "a stranger replaces a message by an invitation", user("carol"), &inbox, invitation("carol"));
    let delivered = vec![(inbox.clone(), Value::Null), (format!("inbox/bob/{ODD_ID}"), Value::Null)];
    table.add(true, "the owner deletes delivered messages together", user("bob"), Op::Write(delivered.clone()));
    table.add(false, "someone else deletes messages together", user("alice"), Op::Write(delivered));
    table.write(false, "the owner replaces a received message", user("bob"), &inbox, message("bob"));
    table.write(false, "the owner replaces a sent copy", user("alice"), &sent, message("alice"));
    for who in ["alice", "bob"] {
        for (field, value) in [("body", json!("edited")), ("sentAt", json!({ ".sv": "timestamp" })), ("extra", json!("x")), ("group", Value::Null)] {
            table.write(false, format!("{who} writes {value} as the {field} of a received message"), user(who), &format!("{inbox}/{field}"), value);
        }
    }
    table.write(false, "the owner edits the text of a sent copy", user("alice"), &format!("{sent}/body"), json!("edited"));
    table.write(false, "the owner drops the group of a sent copy", user("alice"), &format!("{sent}/group"), Value::Null);
    table.write(false, "one field of a message", user("alice"), &format!("inbox/bob/{NEW_ID}/body"), json!("hi"));
}

/// The type, length and form of every field, in both folders.
fn fields(table: &mut Table) {
    let chat = message("alice");
    table.stored(true, "a complete message", chat.clone());
    let bare = without(&without(&chat, "fromName"), "group");
    table.stored(true, "a message without a name or group", bare);
    for field in ["from", "fromEmail", "to", "body", "sentAt", "kind"] {
        table.stored(false, &format!("no {field}"), without(&chat, field));
    }
    for field in ["from", "fromEmail", "fromName", "to", "group", "body", "sentAt", "kind"] {
        for value in [json!(true), json!(7), json!(""), json!({ "x": "y" }), json!({ "0": { "0": "bob@example.com" } })] {
            table.stored(false, &format!("{value} as {field}"), with(&chat, field, value));
        }
        let plain = if field == "to" { json!({ "0": "bob@example.com" }) } else { chat[field].clone() };
        let mut priority = plain.as_object().filter(|_| field == "to").map_or(json!({ ".value": plain }), |map| json!(map));
        priority[".priority"] = json!("x".repeat(10_000));
        table.stored(false, &format!("a priority on {field}"), with(&chat, field, priority));
    }
    table.stored(false, "a priority on the message", with(&chat, ".priority", json!("x")));
    table.stored(false, "an unknown field", with(&chat, "extra", json!("x")));
    table.stored(false, "an unknown field with children", with(&chat, "extra", json!({ "a": { "b": 1 } })));
    table.stored(false, "a text in place of a message", json!("hello"));
    table.stored(false, "a number in place of a message", json!(1));
    table.stored(false, "a list in place of a message", json!(["hello"]));

    table.stored(true, "the longest text", with(&chat, "body", json!("x".repeat(4000))));
    table.stored(false, "a text one too long", with(&chat, "body", json!("x".repeat(4001))));
    let sealed = |length: usize| format!("hermes1.{}", "aZ09_-".repeat(3000)[..length - 8].to_owned());
    table.stored(true, "an encrypted text longer than a readable one", with(&chat, "body", json!(sealed(4001))));
    table.stored(true, "the longest encrypted text", with(&chat, "body", json!(sealed(18_000))));
    table.stored(false, "an encrypted text one too long", with(&chat, "body", json!(sealed(18_001))));
    for (what, text) in [("a space", format!("{} a", sealed(5000))), ("a line break at the end", format!("{}\n", sealed(5000))),
        ("something in front", format!("x{}", sealed(5000))), ("another number", sealed(5000).replace("hermes1", "hermes2")),
        ("a mark at the end", format!("{}.", sealed(5000)))] {
        table.stored(false, &format!("a long encrypted text with {what}"), with(&chat, "body", json!(text)));
    }
    table.stored(true, "a text of one character", with(&chat, "body", json!("x")));
    table.stored(true, "a text of several lines", with(&chat, "body", json!("a\n\tb \u{1f600}")));

    table.stored(true, "the longest name", with(&chat, "fromName", json!("n".repeat(40))));
    table.stored(false, "a name one too long", with(&chat, "fromName", json!("n".repeat(41))));
    table.stored(true, "a name of one character", with(&chat, "fromName", json!("n")));
    table.stored(true, "a name in another script", with(&chat, "fromName", json!("\u{d06}\u{d32}\u{d40}\u{d38}\u{d4d}  K")));
    for (what, name) in [("inside", "a\nb"), ("at the end", "a\n"), ("at the start", "\na"), ("as a tab", "a\tb"), ("as a return", "a\rb")] {
        table.stored(false, &format!("a name with a line break {what}"), with(&chat, "fromName", json!(name)));
    }

    table.stored(true, "a group name with every kind of character", with(&chat, "group", json!("az-09_.")));
    table.stored(true, "the longest group name", with(&chat, "group", json!("g".repeat(32))));
    table.stored(false, "a group name one too long", with(&chat, "group", json!("g".repeat(33))));
    for group in ["Team", "a b", "a\n", "\na", "a,b", "a@b", "\u{e9}a", "a\u{e9}"] {
        table.stored(false, &format!("{group:?} as a group name"), with(&chat, "group", json!(group)));
    }

    table.stored(true, "the server's time given as a number", with(&chat, "sentAt", json!(NOW)));
    for (what, time) in [("a millisecond ago", json!(NOW - 1)), ("a millisecond ahead", json!(NOW + 1)), ("zero", json!(0)),
        ("negative", json!(-1)), ("half a millisecond off", json!(NOW as f64 + 0.5)), ("as text", json!(NOW.to_string()))] {
        table.stored(false, &format!("a time {what}"), with(&chat, "sentAt", time));
    }
    for kind in ["Chat", "chat ", "chat\n", "reaction", "invited", "null"] {
        table.stored(false, &format!("{kind:?} as a kind"), with(&chat, "kind", json!(kind)));
    }
    table.stored(true, "an acceptance", with(&chat, "kind", json!("accept")));
}

/// The list of recipients, which is a map of numbers to addresses.
fn recipients(table: &mut Table) {
    let chat = message("alice");
    let list = |count: usize| json!(vec!["bob@example.com"; count]);
    table.stored(true, "fifty recipients", with(&chat, "to", list(50)));
    table.stored(false, "fifty-one recipients", with(&chat, "to", list(51)));
    table.stored(false, "no recipients", with(&chat, "to", json!([])));
    table.stored(false, "a list that does not start at 0", with(&chat, "to", json!({ "1": "bob@example.com" })));
    for key in ["50", "99", "00", "01", "100", "-1", "x", "1 ", " 1", "1e1"] {
        let to = json!({ "0": "bob@example.com", key: "bob@example.com" });
        table.stored(false, &format!("a recipient numbered {key:?}"), with(&chat, "to", to));
    }
    table.stored(true, "the longest address", with(&chat, "to", json!([format!("{}@example.com", "a".repeat(242))])));
    table.stored(false, "an address one too long", with(&chat, "to", json!([format!("{}@example.com", "a".repeat(243))])));
    table.stored(true, "a recipient past ASCII", with(&chat, "to", json!(["ren\u{e9}@example.com"])));
    for to in ["bob", "@example.com", "bob@", "a@b@c", "bob @example.com", "bob@example.com\n", "\nbob@example.com", "bob@exa\tmple.com"] {
        table.stored(false, &format!("{to:?} as a recipient"), with(&chat, "to", json!([to])));
    }
    for value in [json!(7), json!(true), json!(["bob@example.com"]), json!({ "a": "bob@example.com" })] {
        table.stored(false, &format!("{value} as the second recipient"), with(&chat, "to", json!(["bob@example.com", value])));
    }
    let priority = json!([{ ".value": "bob@example.com", ".priority": "x" }]);
    table.stored(false, "a priority on a recipient", with(&chat, "to", priority));
}

/// Messages written as one update of their fields, each at its own path, so
/// that no write is made at the message itself.
fn by_field(table: &mut Table) {
    let parts = |place: &str, message: &Value| -> Vec<(String, Value)> {
        message.as_object().unwrap().iter().map(|(field, value)| (format!("{place}/{field}"), value.clone())).collect()
    };
    let chat = message("alice");
    for folder in ["inbox/bob", "sent/alice"] {
        let place = format!("{folder}/{NEW_ID}");
        table.add(true, format!("{folder}: every field by itself"), user("alice"), Op::Write(parts(&place, &chat)));
        for field in ["from", "fromEmail", "to", "body", "sentAt", "kind"] {
            let name = format!("{folder}: every field by itself but {field}");
            table.add(false, name, user("alice"), Op::Write(parts(&place, &without(&chat, field))));
        }
        for field in ["from", "fromEmail", "fromName", "to", "to/0", "group", "body", "sentAt", "kind", "extra"] {
            let mut writes = parts(&place, &chat);
            writes.push((format!("{place}/{field}/x"), json!("bob@example.com")));
            table.add(false, format!("{folder}: something below {field}"), user("alice"), Op::Write(writes));
        }
        let odd = format!("{folder}/zzzzzzzzzzzzzzzzzzzz");
        table.add(false, format!("{folder}: every field under a bad ID"), user("alice"), Op::Write(parts(&odd, &chat)));
        table.add(false, format!("{folder}: every field, each changed"), user("alice"),
            Op::Write(parts(&format!("{folder}/{OLD_ID}"), &chat)));
    }
    let stranger = parts(&format!("inbox/bob/{NEW_ID}"), &message("carol"));
    table.add(false, "a stranger's message, field by field", user("carol"), Op::Write(stranger));
}

/// Invitations, which any stranger may send, so they hold as little as possible.
fn invitations(table: &mut Table) {
    // The place is named after the sender, so there is one for each.
    let inbox = "inbox/bob/carol".to_owned();
    let invite = invitation("carol");
    table.write(true, "a stranger's invitation", user("carol"), &inbox, invite.clone());
    let sent = format!("sent/carol/{NEW_ID}");
    let fan_out = vec![(inbox.clone(), invite.clone()), (sent, invite.clone())];
    table.add(true, "an invitation with its sent copy", user("carol"), Op::Write(fan_out));
    table.write(false, "an unverified invitation", unverified("carol"), &inbox, invite.clone());
    table.write(false, "an invitation without signing in", Value::Null, &inbox, invite.clone());
    table.write(false, "an invitation in someone else's name", user("carol"), &inbox, invitation("alice"));
    table.write(false, "an invitation with an ID that sorts last", user("carol"), "inbox/bob/zzzzzzzzzzzzzzzzzzzz", invite.clone());
    table.write(false, "an invitation to an impossible uid", user("carol"), "inbox/not a uid/carol", invite.clone());
    table.write(false, "an invitation to a uid one too long", user("carol"), &format!("inbox/{}/carol", "u".repeat(129)), invite.clone());
    table.write(false, "an invitation to a uid with a mark at the end", user("carol"), "inbox/bob-/carol", invite.clone());
    table.write(false, "an invitation to a uid with a mark at the start", user("carol"), "inbox/-bob/carol", invite.clone());
    table.write(true, "an invitation to the longest uid", user("carol"), &format!("inbox/{}/carol", "u".repeat(128)), invite.clone());

    // One waits for each sender, so nobody can fill an inbox.
    table.write(false, "a stranger's invitation under a message ID", user("carol"), &format!("inbox/bob/{NEW_ID}"), invite.clone());
    table.write(false, "a stranger's invitation in another's place", user("carol"), "inbox/bob/alice", invite.clone());
    table.write(false, "a stranger's invitation in a made-up place", user("carol"), "inbox/bob/carol2", invite.clone());
    let both = vec![("inbox/bob/carol".to_owned(), invite.clone()), (format!("inbox/bob/{NEW_ID}"), invite.clone())];
    table.add(false, "two invitations at once", user("carol"), Op::Write(both));
    let erin = invitation("erin");
    table.write(false, "a second invitation while one waits", user("erin"), "inbox/bob/erin", erin.clone());
    table.write(false, "a waiting invitation changed by its sender", user("erin"), "inbox/bob/erin/body", json!("x"));
    table.write(false, "a waiting invitation taken back by its sender", user("erin"), "inbox/bob/erin", Value::Null);
    let again = vec![("inbox/bob/erin".to_owned(), Value::Null), ("inbox/bob/erin".to_owned(), erin)];
    table.add(false, "a waiting invitation taken back and sent again", user("erin"), Op::Write(again));
    table.write(true, "the owner deletes a waiting invitation", user("bob"), "inbox/bob/erin", Value::Null);
    let accept = vec![("contacts/bob/erin".to_owned(), json!(true)), ("inbox/bob/erin".to_owned(), Value::Null)];
    table.add(true, "the owner accepts and clears the invitation at once", user("bob"), Op::Write(accept));
    let accept = vec![("contacts/bob/carol".to_owned(), json!(true)), ("inbox/bob/carol".to_owned(), Value::Null)];
    table.add(true, "the owner accepts someone with no invitation waiting", user("bob"), Op::Write(accept));
    table.write(false, "a chat message in the place of invitations", user("carol"), "inbox/bob/carol", message("carol"));
    table.write(false, "a friend's chat message in the place of invitations", user("alice"), "inbox/bob/alice", message("alice"));
    table.write(true, "a friend's invitation in its place", user("alice"), "inbox/bob/alice", invitation("alice"));
    table.write(false, "a sent copy in the place of invitations", user("alice"), "sent/alice/alice", invitation("alice"));

    let own = invitation("alice");
    table.stored(true, "an invitation", own.clone());
    table.stored(true, "the longest invitation", with(&own, "body", json!("x".repeat(1000))));
    table.stored(false, "an invitation one too long", with(&own, "body", json!("x".repeat(1001))));
    let sealed = format!("hermes1.{}", "a".repeat(5000));
    table.stored(false, "a long encrypted invitation", with(&own, "body", json!(sealed)));
    table.stored(false, "an invitation naming a group", with(&own, "group", json!("team")));
    table.stored(false, "an invitation to two people", with(&own, "to", json!(["bob@example.com", "carol@example.com"])));
}
