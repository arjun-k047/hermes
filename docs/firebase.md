# Firebase backend design

Status, December 2026: released in 0.5.0. Requests, replies and the
event stream are read and written in `src/firebase.rs`, sent over HTTPS by
`src/cloud.rs`, and routed between Firebase and Gmail by `src/carrier.rs`.
The security rules are in `firebase/database.rules.json`. Checked against the
live project: sign-in errors and a locked database for anonymous reads. The
rules were made stricter in 0.5.2 (see Security rules). The client's handling of
errors, expired tokens and hostile data is tested against a local HTTPS
server (`src/testing.rs`).

## Why

Gmail limits a personal account to about 500 mails a day and needs an app
password, which in turn needs 2-Step Verification. A Firebase project on the
free Spark plan needs no card, delivers messages over a live connection, and
lets a user sign in with an email address and a password chosen for Hermes.

## Choices

| Question | Choice | Reason |
|---|---|---|
| Database | Realtime Database | Its REST API streams changes over HTTPS as server-sent events, so a Rust client needs no Firebase SDK. Firestore's live updates are offered through its client SDKs, not its REST API. |
| Sign-in | Firebase Authentication, email and password, over its REST API | Works from a terminal with no browser step. The email must be verified before the rules allow any access, so nobody can act as an address they do not own. |
| Message layout | One copy per recipient, in `/inbox/<uid>`, deleted once the recipient has saved it | Each inbox is readable only by its owner, so only the people a message was sent to can read it. One stream per running client. |
| History | SQLite file on each computer (`src/history.rs`) | What is not stored in the database cannot leak from it. |
| Gmail | Kept as an optional fallback | Used for people who are not on Hermes's Firebase yet, and for invitations to people who do not use Hermes. A Firebase-only user needs no app password. |

Chat is encrypted on the sender's computer since 0.7; see
[encryption.md](encryption.md).

## Data

```text
/emailToUid/<email key>        = <uid>          written by that user only
/keys/<uid>                    = <public key>   written by <uid> only
/contacts/<uid>/<other uid>    = true           the people <uid> has accepted
/inbox/<uid>/<push id>         = message        readable by <uid> only
/inbox/<uid>/<sender's uid>    = invitation     readable by <uid> only
/sent/<uid>/<push id>          = message        only from versions before 0.6
```

An email key is the address without a plus tag, in lower case, with `.`
written as `,`. A message has `from` (the sender's uid), `fromEmail`,
`fromName`, `to` (every recipient's address), `group`, `body`, `sentAt`
(set by the server) and `kind` (`chat`, `invite` or `accept`). A message is
written into every recipient's inbox in one multi-path update. The `body` of an
encrypted message starts with `hermes1.`; `fromName` and `group` are then inside
it and not written beside it.

## Security rules

`firebase/database.rules.json`, deployed in the Firebase console:

- Nothing is readable or writable unless a rule below allows it.
- Every write needs a signed-in user whose email is verified.
- `/emailToUid/<key>` can be written only by the user whose verified email
  that key is, and only with their own uid. Any verified user can read a
  single key, which is how a sender finds a recipient.
- `/keys/<uid>` is written only by `<uid>` and must be 1622 characters of
  URL-safe base64. Any verified user can read a single key, but not list them.
- Reading one's own inbox, sent folder or contacts needs a verified email too.
  Someone who opened an account for an address before its owner holds an
  unverified token for up to an hour after the owner takes the account over.
- `/contacts/<uid>` is written only by `<uid>`: single entries, always `true`,
  under something that can be a user ID. Entries can be deleted one by one or
  all together.
- `/sent/<uid>` is written only by `<uid>`. Copies can be added and deleted,
  not changed.
- `/inbox/<uid>` is readable only by `<uid>`. A new message can be added by
  someone `<uid>` has accepted, or by anyone when it is an invitation (it
  then shows as a chat request). Messages cannot be changed afterwards;
  only the owner can delete them.
- Someone `<uid>` has not accepted can write only to
  `/inbox/<uid>/<their own uid>`, and only an invitation. While one is there it
  cannot be replaced, so each sender has at most one waiting. Nothing but an
  invitation can be stored in that place.
- Every other message must have an ID of the form Hermes makes. All have exactly the known
  fields, none with a priority:

| Field | Must be |
|---|---|
| `from` | the sender's own uid |
| `fromEmail` | the sender's verified address in lower case, plain ASCII, no comma |
| `fromName` (optional) | 1 to 40 characters, no line breaks or tabs |
| `to` | 1 to 50 addresses numbered from 0, each at most 254 characters |
| `group` (optional) | 1 to 32 of `a-z 0-9 _ . -` |
| `body` | 1 to 4000 characters, or up to 18,000 when it starts with `hermes1.` and goes on in URL-safe base64 |
| `sentAt` | the server's time at the moment of writing |
| `kind` | `chat`, `invite` or `accept` |

- An invitation, which any stranger may send, has one recipient, no group and
  at most 1000 characters.

Known gaps:

- Invitations are limited for each account, not in all. Someone with many
  verified accounts can still send one from each.
- Rules cannot count, so a verified user can fill their own contacts and the
  inboxes of people who accepted them. `/sent` stays writable so that versions
  before 0.6 can still send.
- The time inside a message ID is the sender's. The client does not use it.
- The text of a message and a name may hold control characters and invisible
  ones. The client removes them when it shows them.
- Any verified user can ask whether an address uses Hermes, which is also how
  a sender finds a recipient.
- The rules cannot tell whether a message that looks encrypted is. They still take
  readable chat, so that versions before 0.7 and `--plain` work.

### Tests

`cargo test rules` runs the rules against a table of allowed and refused cases
(`src/rules/cases.rs`), runs the client against them from sign-up to
`delete-account`, and changes one part of the rules at a time to check that a
case notices. The rules are evaluated by `src/rules/engine.rs`, which follows
Firebase's documentation but is not Firebase.

So, before publishing changed rules, check these in the console's Rules
Playground. It tests what is in the editor, published or not:

1. The rules are accepted without an error or a warning.
2. Signed in with a verified address, a read of one's own inbox succeeds; with
   `email_verified` set to `false` it fails; a read of someone else's fails.
3. An invitation from a stranger under their own uid succeeds. The same as
   `chat` fails, and so does one with another user's `from`, under a push ID, under
   another uid, with a `to` that is a text, or with `sentAt` set to 1.
4. A `set` of `{"z": "hi"}` at `/inbox/<uid>/<id>/extra/x/y` fails. The rules
   rely on Firebase also checking the levels above the place written to. This
   write fails for other reasons too, so it does not prove that by itself. Two
   extra rules in the editor do, without publishing them: below
   `"$k": { ".write": "auth !== null" }` the same write succeeds, and with
   `"$other": { ".validate": false }` added inside `$k` it fails.
5. A user whose address has several dots (`a.b.c@gmail.com`) can write
   `/emailToUid/a,b,c@gmail,com`, and nobody else can. The Playground takes only
   objects as data, so use `update` at `/emailToUid` with the key in the data.

The rules of 0.5.2 passed the checks of that time on 18 December 2026, and 18
more cases on lengths, patterns and sent copies, and were then published. The
rules of 0.6 passed all five the same day, and 19 more cases between two real
accounts, one of which had accepted the other. They were then published, and an
invitation, a second one while it waited, its acceptance and a chat both ways
between two 0.6 clients behaved as described here. Firebase counts `length` in
UTF-16 units. After publishing other rules, such a chat shows that the server's
time is accepted (`sentAt` must equal `now`).

`scripts/check-rules.mjs` runs the rules on Google's Realtime Database emulator.
Those of 0.7 answered all 43 cases there as they should, on keys, encrypted
messages and attempts by a stranger. The emulator does not know `\s` in a pattern,
which Firebase itself accepts, so the script puts a range of characters in its
place. They were published on 20 December 2026. Two 0.6 clients, two 0.7 clients
and one of each then chatted under them, also with a message of 3990 characters,
and the database showed no text, group or nickname of an encrypted message.

After changing the rules on keys or on the length of messages, check in the
Playground, besides the list above:

1. Signed in with a verified address, `/keys/<uid>` can be read for any uid and
   written only for one's own, and 1621 characters are refused.
2. A chat message between two accounts that accepted each other, with a `body` of
   `hermes1.` and 5000 letters, succeeds; with 5000 letters alone it fails.

## Signing in

1. `hermes setup` with Firebase chosen asks for the address and a new Hermes
   password, then calls `accounts:signUp`. If the address already has an
   account, it signs in with `accounts:signInWithPassword` instead.
2. It sends a verification email (`accounts:sendOobCode`, `VERIFY_EMAIL`)
   and waits until `accounts:lookup` reports the address as verified, then
   gets a fresh ID token, because only tokens issued after verification
   carry the verified claim.
3. It writes `/emailToUid/<key>` and keeps the refresh token in the system
   keyring. The password is not stored.
4. Each run exchanges the refresh token for an ID token (valid for an hour)
   at `securetoken.googleapis.com`, and again when the stream reports
   `auth_revoked`.

If someone created an unverified account for the address first, the owner
takes it over with a password-reset email (`PASSWORD_RESET`), which only the
mailbox owner receives.

## Sending and receiving

- Sending looks up each recipient's uid. Recipients on Firebase get the
  message there; the rest go by Gmail if it is set up, otherwise Hermes says
  they are not on Hermes yet and suggests inviting them.
- `hermes add` and `hermes accept` also write `/contacts/<uid>/<their uid>`,
  so the rules let that person's messages in. `hermes remove` deletes that
  entry again for the account in use.
- Receiving is always: save in the history, show, delete from the database. If
  Hermes stops before deleting, the message is read again, found in the history
  by sender and ID, and deleted. An error while saving deletes nothing.
- The watch window streams `/inbox/<uid>` (`Accept: text/event-stream`),
  reconnecting with the same backoff as the IMAP watcher, alongside IMAP
  when Gmail is set up. It shows what was added to the history since it last
  looked, also when another Hermes on the same computer added it.
- Accepting someone writes the contact and deletes their waiting invitation in
  one update. An ignored invitation stays, which keeps its place taken.
- A request refused because the ID token expired is repeated once with a new
  one. A refusal by the rules is not.
- `hermes inbox` first collects `/inbox/<uid>`, and `/sent/<uid>` for what older
  versions left there, in pages (`orderBy="$key"&startAt=…&limitToFirst=200`), and
  then shows the history.

## Limits on the Spark plan

Realtime Database: 100 simultaneous connections (each open watch window is
one), 1 GB stored and 10 GB downloaded a month. A text message is well under
a kilobyte, and clients delete each one once it is saved in their local history.

## Configuration

A client needs the project's **Web API key** and **Realtime Database URL**.
Neither is secret. They will be read from a `[firebase]` section of the
settings file, and release builds can carry them as defaults so friends do
not have to type them.
