//! Tests of the security rules in `firebase/database.rules.json`.
//!
//! [`engine`] evaluates the part of the Realtime Database rules language that
//! file uses, against a database in memory, so the rules are tested by plain
//! `cargo test` with no account, network or emulator. It follows Firebase's
//! documentation. Where that leaves room for doubt (see [`engine::Reading`]),
//! every case must have the same answer under each reading. It is still a
//! model of Firebase, not Firebase: `docs/firebase.md` lists what to check in
//! the console before the rules are published.
//!
//! [`cases`] is the table of what must be allowed and refused. The tests run
//! it against the rules, and then against copies of the rules with one part
//! changed at a time, each of which the table must notice.

mod cases;
mod engine;

use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};

use cases::{Case, NEW_ID, NOW, Op, fixture, message, user};
use engine::{Database, Expr, Node, Reading, Rules};

use crate::cloud::Cloud;
use crate::cloud::tests::{cloud, database, outgoing, private, run};
use crate::firebase::{self, Envelope};
use crate::invite::{accept_text, invite_text};
use crate::message::Kind;
use crate::seal::{self, Content, Context, tests::identity};
use crate::testing::{FakeFirebase, Reply, Request};

const FILE: &str = include_str!("../firebase/database.rules.json");

fn refused(rules: &Rules, uid: &str, path: &str, value: Value) -> bool {
    Reading::all().into_iter().all(|reading| {
        let write = Op::Write(vec![(path.to_owned(), value.clone())]);
        !write.allowed(rules, &fixture(), &user(uid), reading)
    })
}

#[test]
fn every_case_is_answered_as_listed() {
    let (rules, cases, database) = (Rules::parse(FILE), cases::all(), fixture());
    for reading in Reading::all() {
        let wrong: Vec<String> = cases
            .iter()
            .filter(|case| !case.is_met(&rules, &database, reading))
            .map(|case| format!("should be {}: {}", if case.allowed { "allowed" } else { "refused" }, case.name))
            .collect();
        assert!(wrong.is_empty(), "{} of {} cases, {reading:?}:\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    }
}

#[test]
fn case_names_are_unique() {
    let mut names: Vec<String> = cases::all().into_iter().map(|case| case.name).collect();
    let count = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), count);
}

/// Changes one part of the rules at a time. A change no case notices means a
/// rule without a test, or a rule that does nothing.
#[test]
fn every_part_of_the_rules_is_needed_by_a_case() {
    let (cases, database, readings) = (cases::all(), fixture(), Reading::all());
    let mutants = Rules::parse(FILE).mutants();
    assert!(mutants.len() > 100, "only {} changes were tried", mutants.len());
    let noticed = |rules: &Rules| {
        readings.iter().any(|&reading| cases.iter().any(|case: &Case| !case.is_met(rules, &database, reading)))
    };
    assert!(!noticed(&Rules::parse(FILE)), "the rules as they are fail a case, so this test could not tell");
    let missed: Vec<&str> =
        mutants.iter().filter(|(_, rules)| !noticed(rules)).map(|(change, _)| change.as_str()).collect();
    assert!(missed.is_empty(), "{} of {} changes went unnoticed:\n{}", missed.len(), mutants.len(), missed.join("\n"));
}

#[test]
fn inbox_and_sent_check_the_fields_of_a_message_alike() {
    let file: Value = serde_json::from_str(FILE).unwrap();
    let mut folders = ["inbox", "sent"].map(|folder| file["rules"][folder]["$uid"]["$messageId"].clone());
    for folder in &mut folders {
        assert!(folder.as_object_mut().unwrap().remove(".write").is_some());
    }
    assert_eq!(folders[0], folders[1]);
}

/// `==` converts types in ways the documentation leaves open.
#[test]
fn the_rules_compare_without_converting_types() {
    Rules::parse(FILE).visit(&mut |place, expr| {
        if let Expr::Binary(operator, ..) = expr {
            assert!(!matches!(operator.as_str(), "==" | "!="), "{place} compares with {operator}");
        }
    });
}

#[test]
fn the_kinds_and_limits_of_the_client_are_those_of_the_rules() {
    let kinds = [Kind::Chat, Kind::Invite, Kind::Accept].map(firebase::kind_name);
    assert_eq!(kinds, ["chat", "invite", "accept"], "the names the cases use");
    for limit in [firebase::MAX_BODY_LEN, firebase::MAX_FROM_NAME_LEN] {
        assert!(FILE.contains(&format!("length <= {limit}")), "{limit}");
    }
    assert!(FILE.contains(&format!("length <= {}", firebase::MAX_SEALED_LEN)));
    assert!(FILE.contains(&format!("length === {}", crate::seal::PUBLIC_TEXT_LEN)));
    assert_eq!(firebase::MAX_RECIPIENTS, 50, "the rules allow the indexes 0 to 49");
}

#[test]
fn huge_payloads_are_refused_wherever_they_are_put() {
    let rules = Rules::parse(FILE);
    let huge = "x".repeat(1_000_000);
    let many: Map<String, Value> = (0..5_000).map(|at| (at.to_string(), json!("bob@example.com"))).collect();
    for payload in [json!(huge), json!({ "a": huge }), json!([huge]), json!(many)] {
        for folder in ["inbox/bob", "sent/alice"] {
            for field in ["from", "fromEmail", "fromName", "to", "group", "body", "sentAt", "kind", "extra"] {
                let mut altered = message("alice");
                altered[field] = payload.clone();
                assert!(refused(&rules, "alice", &format!("{folder}/{NEW_ID}"), altered), "{folder} {field}");
            }
        }
        for path in ["contacts/alice", "contacts/alice/carol", "emailToUid/alice@example,com", "sent/alice", "junk", ""] {
            assert!(refused(&rules, "alice", path, payload.clone()), "{path:?}");
        }
    }
}

/// The largest messages the client builds, of each kind, must be accepted.
#[test]
fn messages_built_by_the_client_are_accepted() {
    let rules = Rules::parse(FILE);
    let name = "n".repeat(40);
    let longest_address = format!("{}@example.com", "a".repeat(242));
    for (kind, body, group, count) in [
        (Kind::Chat, "x".repeat(4000), Some("team-1.a_b"), 50),
        (Kind::Chat, "two\nlines\tand \u{1f600}".to_owned(), None, 1),
        (Kind::Invite, invite_text(&longest_address, &longest_address), None, 1),
        (Kind::Accept, accept_text(&longest_address), None, 1),
    ] {
        let envelope = Envelope {
            from: "alice".into(),
            from_email: "alice@example.com".into(),
            from_name: Some(name.clone()),
            to: vec![longest_address.clone(); count],
            group: group.map(str::to_owned),
            body,
            sent_at: 0,
            kind: firebase::kind_name(kind).into(),
            protection: None,
        };
        let update = firebase::fan_out(&envelope, &firebase::push_id(NOW, [9; 12]), &["bob".to_owned()]);
        let write = Op::Write(update.as_object().unwrap().clone().into_iter().collect());
        for reading in Reading::all() {
            assert!(write.allowed(&rules, &fixture(), &user("alice"), reading), "{kind:?}, {reading:?}");
        }
    }
}

/// The longest text, name and group a message may have, encrypted.
#[test]
fn the_longest_encrypted_message_is_accepted() {
    let rules = Rules::parse(FILE);
    let to = vec!["bob@example.com".to_owned()];
    let context = Context { id: NEW_ID, from: "alice@example.com", to: &to };
    // Characters of one UTF-16 unit that take three bytes, and names that take the most.
    let content = Content { sent: 0, name: Some("\u{1f600}".repeat(40)), group: Some("g".repeat(32)), body: "\u{d06}".repeat(4000) };
    let sealed = seal::seal(&identity(1), identity(2).public(), &context, &content).unwrap();
    assert!(sealed.len() > 17_000 && sealed.len() <= firebase::MAX_SEALED_LEN, "{}", sealed.len());
    let mut stored = message("alice");
    stored["body"] = json!(sealed);
    let write = Op::Write(vec![(format!("inbox/bob/{NEW_ID}"), stored)]);
    for reading in Reading::all() {
        assert!(write.allowed(&rules, &fixture(), &user("alice"), reading), "{reading:?}");
    }
}

/// Keys, sending and the first answer, with the real rules in between.
#[test]
fn encrypted_chat_works_under_the_rules() {
    run(async {
        let (stored, server, mut cloud) = under_the_rules(json!({
            "emailToUid": { "bob@example,com": "u2" },
            "contacts": { "u2": { "u1": true } },
            "keys": { "u2": identity(2).public().to_text() },
        }))
        .await;
        let own = cloud.ready().await.unwrap();
        assert_eq!(stored.lock().unwrap().at("keys/u1").unwrap().to_json(), json!(own.public().to_text()));
        let bob = vec![("bob@example.com".to_owned(), "u2".to_owned())];
        cloud.send_sealed(&private("hello"), &bob).await.unwrap();
        assert_eq!(count(&stored, "inbox/u2"), 1);
        assert!(!stored.lock().unwrap().at("inbox/u2").unwrap().to_json().to_string().contains("hello"));
        cloud.reset_keys().await.unwrap();
        assert_ne!(stored.lock().unwrap().at("keys/u1").unwrap().to_json(), json!(own.public().to_text()));
        cloud.accept_contact("u2", "bob@example.com").await.unwrap();

        // Under the rules of 0.6 there is no place for keys, so nothing is sent.
        let old = Reply::Full(401, r#"{"error":"Permission denied"}"#.into());
        let Reply::Full(status, body) = old else { unreachable!() };
        let closed = database(move |_| Reply::Full(status, body.clone())).await;
        cloud = crate::cloud::tests::cloud(&closed);
        let error = format!("{:#}", cloud.send_sealed(&private("hello"), &bob).await.unwrap_err());
        assert!(error.contains("encryption key") && error.contains("Permission denied"), "{error}");
        assert!(closed.database_requests().iter().all(|request| request.method == "GET"));
        drop(server);
    });
}

/// Answers the client's requests from a database in memory, signed in as
/// `u1`, with the real rules deciding what is allowed.
fn guarded(stored: Arc<Mutex<Database>>) -> impl Fn(&Request) -> Reply + Send + Sync {
    let rules = Rules::parse(FILE);
    let auth = json!({ "uid": "u1", "token": { "email": "Alice@example.com", "email_verified": true } });
    move |request| {
        let mut database = stored.lock().unwrap();
        let path = percent_decode(request.path().strip_suffix(".json").unwrap());
        let body = || serde_json::from_str::<Value>(&request.body).unwrap();
        let writes = match request.method.as_str() {
            "GET" if rules.can_read(&database, &auth, NOW, &path, Reading::default()) => {
                return Reply::ok(page(database.at(&path).map_or(Value::Null, Node::to_json), &request.target));
            }
            "GET" => return Reply::Full(401, r#"{"error":"Permission denied"}"#.into()),
            "PUT" => vec![(path, body())],
            "DELETE" => vec![(path, Value::Null)],
            "PATCH" => body().as_object().unwrap().clone().into_iter().collect(),
            other => panic!("unexpected {other}"),
        };
        let Some(changed) = rules.write(&database, &auth, NOW, &writes, Reading::default()) else {
            return Reply::Full(401, r#"{"error":"Permission denied"}"#.into());
        };
        *database = changed;
        Reply::ok("null")
    }
}

/// Applies `startAt` and `limitToFirst` of a query by key, as Firebase does.
fn page(found: Value, target: &str) -> Value {
    let option = |name: &str| target.split('&').find_map(|part| part.strip_prefix(name)).map(percent_decode);
    let Value::Object(children) = found else { return found };
    let start = option("startAt=").map(|key| key.trim_matches('"').to_owned()).unwrap_or_default();
    let count = option("limitToFirst=").map_or(usize::MAX, |count| count.parse().unwrap());
    let page: Map<String, Value> = children.into_iter().filter(|(key, _)| *key >= start).take(count).collect();
    if page.is_empty() { Value::Null } else { Value::Object(page) }
}

fn percent_decode(text: &str) -> String {
    let mut parts = text.split('%');
    let mut decoded = parts.next().unwrap().as_bytes().to_vec();
    for part in parts {
        decoded.push(u8::from_str_radix(&part[..2], 16).unwrap());
        decoded.extend_from_slice(&part.as_bytes()[2..]);
    }
    String::from_utf8(decoded).unwrap()
}

/// The client of alice (`u1`) on a database that starts as `start`, guarded
/// by the real rules.
async fn under_the_rules(start: Value) -> (Arc<Mutex<Database>>, FakeFirebase, Cloud) {
    let stored = Arc::new(Mutex::new(Database::from_json(&start, NOW)));
    let server = database(guarded(Arc::clone(&stored))).await;
    let cloud = cloud(&server);
    (stored, server, cloud)
}

fn count(stored: &Mutex<Database>, path: &str) -> usize {
    stored.lock().unwrap().at(path).map_or(0, |node| node.children.len())
}

/// A message to alice as it is stored.
fn stored_message(from: &str, kind: &str, sent_at: u64) -> Value {
    json!({ "from": from, "fromEmail": format!("{from}@example.com"), "to": ["alice@example.com"], "body": "old",
        "sentAt": sent_at, "kind": kind })
}

/// Everything the client does with the database, under the real rules: sign
/// up, accept, send each kind, collect, remove a friend and delete the account.
#[test]
fn the_client_works_under_the_rules_from_sign_up_to_deletion() {
    run(async {
        let (stored, _server, cloud) = under_the_rules(json!({
            "emailToUid": { "bob@example,com": "u2" },
            "contacts": { "u2": { "u1": true } },
            // Left by versions before 0.5.2 (any ID) and before 0.6 (sent copies).
            "inbox": { "u1": { "zz?old id": stored_message("u2", "chat", 1), "u2": stored_message("u2", "invite", 2) } },
            "sent": { "u1": { "-Nold": stored_message("u1", "chat", 3) } },
        }))
        .await;
        cloud.register().await.unwrap();
        cloud.ready().await.unwrap();
        assert_eq!(cloud.uid_for("bob+hermes@example.com").await.unwrap().as_deref(), Some("u2"));
        cloud.collect().await.unwrap();
        assert_eq!((count(&stored, "inbox/u1"), count(&stored, "sent/u1")), (1, 0), "only the invitation waits");
        cloud.accept_contact("u2", "bob@example.com").await.unwrap();
        assert_eq!((count(&stored, "inbox/u1"), count(&stored, "contacts/u1")), (0, 1));
        for kind in [Kind::Chat, Kind::Invite, Kind::Accept] {
            let mut message = outgoing("hello");
            message.kind = kind;
            // 40 characters, as a nickname may have, in 80 UTF-16 units.
            message.from_name = Some("\u{1f600}".repeat(40));
            cloud.send(&message, &["u2".into()]).await.unwrap();
        }
        let error = cloud.send(&outgoing("hi"), &["u2".into(), "u3".into()]).await.unwrap_err().to_string();
        assert!(error.contains("Permission denied"), "u3 has not accepted alice: {error}");
        assert_eq!((count(&stored, "inbox/u2"), count(&stored, "inbox/u3"), count(&stored, "sent")), (3, 0, 0));
        assert_eq!(cloud.recent(20).unwrap().len(), 6, "three old messages, also the answered invitation, and three sent ones");

        assert!(cloud.revoke_contact("bob@example.com").await.unwrap());
        assert_eq!(count(&stored, "contacts/u1"), 0);
        cloud.accept_contact("u2", "bob@example.com").await.unwrap();
        let late = json!({ "-Nlate": stored_message("u2", "chat", 9) });
        let whole = json!({ "inbox": { "u1": late, "u2": {} }, "contacts": { "u1": { "u2": true } },
            "keys": { "u1": "A".repeat(1622) }, "emailToUid": { "alice@example,com": "u1" } });
        *stored.lock().unwrap() = Database::from_json(&whole, NOW);
        assert_eq!(cloud.delete_data().await.unwrap(), 1);
        assert_eq!(*stored.lock().unwrap(), Database::default(), "nothing of alice is left");
    });
}

#[test]
fn a_stranger_gets_one_invitation_in_until_it_is_answered() {
    run(async {
        let (stored, _server, cloud) = under_the_rules(json!({})).await;
        let mut invite = outgoing("hello");
        invite.kind = Kind::Invite;
        cloud.send(&invite, &["u9".into()]).await.unwrap();
        for _ in 0..3 {
            let error = format!("{:#}", cloud.send(&invite, &["u9".into()]).await.unwrap_err());
            assert!(error.contains("still waiting"), "{error}");
        }
        assert_eq!(count(&stored, "inbox/u9"), 1);
        assert_eq!(cloud.recent(20).unwrap().len(), 1, "refused ones do not look sent");
        // Once u9 has answered and cleared it, there is room for another.
        *stored.lock().unwrap() = Database::default();
        cloud.send(&invite, &["u9".into()]).await.unwrap();
    });
}

#[test]
fn a_full_inbox_is_collected_page_by_page() {
    run(async {
        // More waiting invitations than fit in two pages sort after the chat
        // messages, and more than two pages of those come first.
        let chats = (0..450).map(|at| (firebase::push_id(NOW + at, [1; 12]), stored_message("u2", "chat", NOW + at)));
        let invites = (0..450).map(|at| (format!("x{at:03}"), stored_message(&format!("x{at:03}"), "invite", at + 1)));
        let inbox: Map<String, Value> = chats.chain(invites).collect();
        let (stored, server, cloud) = under_the_rules(json!({ "inbox": { "u1": inbox } })).await;
        cloud.collect().await.unwrap();
        assert_eq!(count(&stored, "inbox/u1"), 450, "the invitations");
        assert_eq!(cloud.recent(1000).unwrap().len(), 900);
        assert_eq!(cloud.invitations(1000).unwrap().len(), 450);
        assert!(server.database_requests().len() < 12, "{} requests", server.database_requests().len());
        cloud.collect().await.unwrap();
        assert_eq!(cloud.recent(1000).unwrap().len(), 900, "nothing doubled");
    });
}
