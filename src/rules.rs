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

use crate::cloud::tests::{cloud, database, outgoing, run};
use crate::firebase::{self, Envelope};
use crate::invite::{accept_text, invite_text};
use crate::message::Kind;
use crate::testing::{Reply, Request};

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
        };
        let update = firebase::fan_out(&envelope, &firebase::push_id(NOW, [9; 12]), &["bob".to_owned()]);
        let write = Op::Write(update.as_object().unwrap().clone().into_iter().collect());
        for reading in Reading::all() {
            assert!(write.allowed(&rules, &fixture(), &user("alice"), reading), "{kind:?}, {reading:?}");
        }
    }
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
                return Reply::ok(database.at(&path).map_or(Value::Null, Node::to_json));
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

fn percent_decode(text: &str) -> String {
    let mut parts = text.split('%');
    let mut decoded = parts.next().unwrap().as_bytes().to_vec();
    for part in parts {
        decoded.push(u8::from_str_radix(&part[..2], 16).unwrap());
        decoded.extend_from_slice(&part.as_bytes()[2..]);
    }
    String::from_utf8(decoded).unwrap()
}

/// Everything the client does with the database, under the real rules: sign
/// up, accept, send each kind, read, remove a friend and delete the account.
#[test]
fn the_client_works_under_the_rules_from_sign_up_to_deletion() {
    run(async {
        // Stored before 0.5.2, when the sender could choose any ID.
        let old = json!({ "zz?old id": { "from": "u2", "fromEmail": "bob@example.com", "to": ["alice@example.com"],
            "body": "old", "sentAt": 1, "kind": "chat" } });
        let start = json!({
            "emailToUid": { "bob@example,com": "u2" }, "contacts": { "u2": { "u1": true } }, "inbox": { "u1": old },
        });
        let stored = Arc::new(Mutex::new(Database::from_json(&start, NOW)));
        let server = database(guarded(Arc::clone(&stored))).await;
        let cloud = cloud(&server);
        let count = |path: &str| stored.lock().unwrap().at(path).map_or(0, |node| node.children.len());

        cloud.register().await.unwrap();
        assert_eq!(cloud.uid_for("bob+hermes@example.com").await.unwrap().as_deref(), Some("u2"));
        cloud.accept_contact("u2").await.unwrap();
        for kind in [Kind::Chat, Kind::Invite, Kind::Accept] {
            let mut message = outgoing("hello");
            message.kind = kind;
            // 40 characters, as a nickname may have, in 80 UTF-16 units.
            message.from_name = Some("\u{1f600}".repeat(40));
            cloud.send(&message, &["u2".into()]).await.unwrap();
        }
        let error = cloud.send(&outgoing("hi"), &["u2".into(), "u3".into()]).await.unwrap_err().to_string();
        assert!(error.contains("Permission denied"), "u3 has not accepted alice: {error}");
        assert_eq!((count("inbox/u2"), count("sent/u1"), count("inbox/u3")), (3, 3, 0));
        assert_eq!(cloud.recent(20).await.unwrap().len(), 4);

        assert!(cloud.revoke_contact("bob@example.com").await.unwrap());
        assert_eq!(count("contacts/u1"), 0);
        cloud.accept_contact("u2").await.unwrap();
        assert_eq!(cloud.delete_data().await.unwrap(), 4);
        assert_eq!((count("inbox/u1"), count("sent/u1"), count("contacts/u1")), (0, 0, 0));
        assert!(stored.lock().unwrap().at("emailToUid/alice@example,com").is_none());
        assert_eq!(count("inbox/u2"), 3, "what alice sent stays with bob");
    });
}
