# Firebase backend design

Status, December 2026: built, not yet released. Requests, replies and the
event stream are read and written in `src/firebase.rs`, sent over HTTPS by
`src/cloud.rs`, and routed between Firebase and Gmail by `src/carrier.rs`.
The security rules are in `firebase/database.rules.json`. Checked against the
live project: sign-in errors and a locked database for anonymous reads. The
rules as published passed the Rules Playground cases listed under Security
rules, including an address with several dots. Sign-up, verification and a
chat between two accounts are still to be run.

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
| Message layout | One copy per recipient, in `/inbox/<uid>`, plus one in the sender's `/sent/<uid>` | Each inbox is readable only by its owner, so only the people a message was sent to can read it. One stream per running client. |
| Gmail | Kept as an optional fallback | Used for people who are not on Hermes's Firebase yet, and for invitations to people who do not use Hermes. A Firebase-only user needs no app password. |

Messages are still readable by Google, as with Gmail, until OpenPGP mode
encrypts them on the sender's machine.

## Data

```text
/emailToUid/<email key>        = <uid>          written by that user only
/contacts/<uid>/<other uid>    = true           the people <uid> has accepted
/inbox/<uid>/<push id>         = message        readable by <uid> only
/sent/<uid>/<push id>          = message        readable by <uid> only
```

An email key is the address without a plus tag, in lower case, with `.`
written as `,`. A message has `from` (the sender's uid), `fromEmail`,
`fromName`, `to` (every recipient's address), `group`, `body`, `sentAt`
(set by the server) and `kind` (`chat`, `invite` or `accept`). A message is
written into every recipient's inbox and the sender's sent folder in one
multi-path update.

## Security rules

`firebase/database.rules.json`, deployed in the Firebase console:

- Nothing is readable or writable unless a rule below allows it.
- Every write needs a signed-in user whose email is verified.
- `/emailToUid/<key>` can be written only by the user whose verified email
  that key is, and only with their own uid. Any verified user can read a
  single key, which is how a sender finds a recipient.
- `/contacts/<uid>` and `/sent/<uid>` are readable and writable only by `<uid>`.
- `/inbox/<uid>` is readable only by `<uid>`. A new message can be added by
  someone `<uid>` has accepted, or by anyone when it is an invitation (it
  then shows as a chat request). Messages cannot be changed afterwards;
  only the owner can delete them.
- Every message must carry the sender's own uid and verified address, a
  known kind, a server time no later than now, and a body of at most 4000
  characters.

To check before relying on them: in the console's Rules Playground, a read of
someone else's inbox fails; a chat message from a stranger fails; an
invitation from a stranger succeeds; a message with another user's `from`
fails; a write from an unverified account fails; a user whose address has
several dots (`a.b.c@gmail.com`) can write `/emailToUid/a,b,c@gmail,com`, and
nobody else can write that key. All of these passed on 18 December 2026.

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
  so the rules let that person's messages in.
- The watch window streams `/inbox/<uid>` (`Accept: text/event-stream`),
  reconnecting with the same backoff as the IMAP watcher, alongside IMAP
  when Gmail is set up.
- `hermes inbox` reads the newest entries of `/inbox/<uid>` and
  `/sent/<uid>` (`orderBy="$key"&limitToLast=<n>`).

## Limits on the Spark plan

Realtime Database: 100 simultaneous connections (each open watch window is
one), 1 GB stored and 10 GB downloaded a month. A text message is well under
a kilobyte. Messages are kept until local history lands; after that, clients
delete what they have saved.

## Configuration

A client needs the project's **Web API key** and **Realtime Database URL**.
Neither is secret. They will be read from a `[firebase]` section of the
settings file, and release builds can carry them as defaults so friends do
not have to type them.
