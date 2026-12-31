# Changelog

All notable changes to Hermes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.10.0] - 2026-12-31

Nothing changes in the database rules or for friends on 0.7 to 0.9.

### Added

- The message history on this computer (`history.db`) is encrypted, with
  XChaCha20-Poly1305 and a random 256-bit key from the system keyring, which also
  holds against a quantum computer. An existing history is encrypted the first
  time it is opened. What stays visible is in `docs/encryption.md`.
- `hermes key export --history` prints the key of the history for a backup, and
  `hermes key import --history` takes it back. Without the key a copy of the file
  cannot be read.

### Changed

- Hermes before this version cannot open the history any more. To be able to go
  back, copy `history.db` before updating.

## [0.9.0] - 2026-12-22

First published as 0.9.0-alpha.1, with the same code. The Firebase part of the
wizard has since been run live with an existing account. A successful Gmail
setup has not been tried live, nor has a first setup by a new user. Nothing
changes in the database rules.

### Added

- A setup wizard: `hermes` on its own, before any account is set up, asks for
  the address, sets up Hermes on Firebase and, if wanted, Gmail. For Gmail it
  explains 2-Step Verification, app passwords and IMAP, logs in to IMAP and SMTP
  before the app password is saved, names the step that failed, and writes
  `hermes-filter.xml`, a Gmail filter that gives chat mail the Hermes label and
  keeps it out of the inbox. Once an account is set up, `hermes` says which one
  is the default.

## [0.8.0] - 2026-12-22

First published as 0.8.0-alpha.1, with the same code. `hermes sign-out
--everywhere` has since been run against the live Firebase project. The sender
warning has not been tried on real Gmail mail. Nothing changes in the database
rules.

### Added

- `hermes sign-out` removes the Hermes sign-in from this computer, and
  `hermes sign-out --everywhere` ends every sign-in of the account by choosing a
  new Hermes password. Firebase cannot cancel one copied sign-in token on
  request; a new password ends all of them. A sign-in that was open elsewhere
  can still read for up to an hour.
- Chat and chat requests that arrive by Gmail are marked
  `(sender not verified by Gmail)` unless Gmail's own check of the mail reports
  a DMARC pass, or a DKIM signature, for the domain of the From address.

### Changed

- A new Hermes password needs at least 12 characters (Firebase takes 6). Setup
  says so when an existing password is shorter.

## [0.7.0] - 2026-12-21

The database rules of this version are live. Versions before 0.7 keep working
under them. Someone who runs Hermes on a Firebase project of their own must
publish them first: without them 0.7 cannot store a key, and sends no chat
through Firebase.

### Added

- End-to-end encryption of chat, on Firebase and by Gmail: X25519 and ML-KEM-768
  together, so a message stays secret while either of them holds, and
  ChaCha20-Poly1305. The database and the mailbox no longer hold the text, the
  group name or the nickname of the sender. Keys are made and shared by
  themselves. The design and its limits are in `docs/encryption.md`; nobody
  outside the project has reviewed it yet.
- `hermes verify <friend>`, and `/verify` in the chat window, show a number that
  both people compare to be sure nobody reads along.
- A warning when the key of a friend changes. Nothing is sent to them, and
  nothing sealed with the new key is opened, until it is confirmed.
- `hermes key export` and `hermes key import` bring the key to a second computer,
  and `hermes key reset` makes a new one.
- `hermes send --plain`, and `/plain` in the chat window, send readable text on
  purpose.
- Attack tests: a hostile database and a hostile mailbox try to read, change,
  repeat, move and forge messages and to swap keys. `scripts/attack.mjs` runs them
  and prints the answers, `scripts/break-checks.mjs` checks that every security
  check has a test, and `scripts/check-rules.mjs` runs the rules on Google's
  emulator.

### Changed

- **Breaking:** chat with a friend needs 0.7 on both sides. A friend who has not
  opened it yet has no key, and Hermes refuses to send rather than send readable
  text. `--plain` still reaches them.
- Chat that arrives unencrypted is marked `(not encrypted)`.
- On a second computer, encrypted messages stay in the database until the key has
  been imported there.
- The security rules have a place for public keys (`/keys/<uid>`), and let
  encrypted messages be up to 18,000 characters long. Readable ones stay at 4000.

## [0.6.0] - 2026-12-18

The database rules of this version are live. Versions before 0.6 can still chat
under them, but can no longer send invitations to people who have not accepted
them yet, so please update.

### Added

- A Linux build (x86_64, glibc 2.28 or later). It has not been tested on Linux
  yet.

### Changed

- Firebase no longer keeps messages. Each one is saved in a history on your
  computer (`history.db`, next to the settings file) and then deleted from the
  database. Sent messages are kept only there. The first run moves what older
  versions left in the database.
- `hermes inbox` and the chat window show the history, also without a
  connection. The window opens with the latest messages and the chat requests
  that wait for an answer, so messages that arrived meanwhile are no longer
  skipped.
- With one account on two computers, a message stays on the computer that
  collects it first, or on both when both chat windows are open.
- `hermes delete-account` keeps the history on this computer and says where it
  is.

### Security

- A stranger can have one invitation waiting in your inbox, until you answer
  it. Before, there was no limit. An ignored one keeps its place, so nothing
  more comes from that account.

### Fixed

- A chat request that was accepted came back as a new request when the friend
  was removed later.

## [0.5.2] - 2026-12-18

Not released by itself; part of 0.6.0.

### Security

- Stricter security rules (`firebase/database.rules.json`):
  - A message ID must have the form Hermes gives it, and the time must be the
    server's own.
  - The recipient list must be 1 to 50 addresses. Before, it could also be a
    single text of any size, which any stranger could put into an inbox.
  - Every field is checked for its type, length and form, and nothing may carry
    a Firebase priority, a hidden value that had no limit.
  - An invitation, the one message a stranger may send, is limited to 1000
    characters, one recipient and no group.
  - Sent copies can no longer be changed, only deleted.
  - Contacts can only be added as accepted, one at a time, under a possible
    user ID.
  - Reading your own inbox, sent folder and contacts needs a verified address.
    Someone who opened an account for an address before its owner could read
    them for up to an hour after the owner took the account over.
  - Sender addresses must be plain ASCII without a comma. Two different
    addresses could otherwise count as the same one.
- The rules are tested by `cargo test`, with about 500 allowed, refused and
  hostile cases. Another test changes the rules one part at a time and checks
  that a case notices.

### Fixed

- A nickname with many emoji made every message fail with "Permission denied".
  It is now shortened to what the rules accept.
- A message to more than 50 people on Firebase, and setup with an address
  outside plain ASCII, are refused with the reason.

## [0.5.1] - 2026-12-18

Everyone on 0.5.0 should update.

### Security

- A stranger could silence a chat window for good with one invitation whose
  message ID sorts after all others. The window now tells new messages by
  their ID being new, not by its order. This also shows messages from friends
  whose clock is slow, which were skipped before.
- Connection errors no longer show the request address, which contains the
  sign-in token or the API key.
- A name or message can no longer imitate another line of the window: names
  stay on one line, later lines of a message are indented, and invisible and
  direction-changing characters are removed. A friend signing with someone
  else's name is shown with who they are, as in `Carol (bob)`.
- `/r` ignores recipients that are not addresses. A sender could put a
  nickname or a group there and have the answer go to them.
- Chat requests whose address contains shell characters are shown without a
  command to copy, and ones from unusable addresses are dropped.
- `hermes remove` also withdraws a friend's permission to write to your
  Firebase inbox.
- Addresses are compared without regard to case for ASCII letters only, so a
  look-alike letter cannot pass for a friend's address. Mail naming several
  senders is skipped. Addresses with control or invisible characters are
  refused.
- A `database_url` containing `\` can no longer send the sign-in to another
  host.

### Fixed

- `hermes delete-account` failed if any stored message had an ID with
  characters such as `?`; database paths are now encoded.
- A request refused because the sign-in token had expired, for example after
  sleep, is repeated once with a new token.
- `/r` to a group message answers the writer even when your group of that name
  does not include them.
- A message over 4000 characters is refused with the reason instead of
  "Permission denied", and an empty message is refused.
- `config.toml` is replaced in one step, so an interrupted write cannot damage
  it, and unusable names or addresses in it are reported.
- `hermes inbox -n 0` no longer fails; a reply from a gateway is reported by
  its status; impossible message times are shown as unknown; when Gmail fails
  after Firebase delivered, the error says who has the message.

## [0.5.0] - 2026-12-18

### Added

- Hermes on Firebase. `hermes setup --firebase` creates a Hermes account (or
  signs in to one) with a Hermes password, verifies the address with an email
  link, and keeps only a refresh token in the system keyring. A Gmail app
  password is no longer needed.
- Messages to friends who use Hermes on Firebase go into their inbox in a
  Firebase Realtime Database over HTTPS; the chat window streams your own
  inbox, so they appear within a second or two. Friends who do not use it yet
  get the message by Gmail when Gmail is set up; otherwise Hermes names who
  could not be reached.
- Security rules (`firebase/database.rules.json`) let only the owner read an
  inbox and accept messages into it only from people the owner has accepted,
  except invitations, which arrive as chat requests. `hermes add`,
  `hermes accept` and the chat window record the people you accept.
- `hermes inbox` and `hermes requests` combine Firebase and Gmail in time
  order; the chat window watches both. `hermes remove <address>` also deletes
  the Hermes sign-in.
- `hermes delete-account` deletes the Hermes account in use: the messages
  stored for it on Firebase, the friends it accepted, its address entry, the
  account itself and its sign-in on this computer. Messages it sent stay with
  their recipients.
- Several accounts on one computer: each uses its own Hermes sign-in and its
  own nickname (`[names]` in the settings file). Setting up another account
  no longer makes it the default; `hermes setup --default` does. Adding your
  own address as a friend is refused.
- `/r <message>` in the chat window answers whoever wrote the last message
  shown; for a group message, everyone in it. Before anyone has written, it
  says so.
- In the chat window, a friend can be answered by the name shown on their
  messages, not only by the nickname you saved them under. A name that could
  mean two people is refused with an explanation.
- A `[firebase]` section in the settings file; builds can carry the
  project's Web API key and database URL (`HERMES_FIREBASE_API_KEY`,
  `HERMES_FIREBASE_DATABASE_URL` at build time).

## [0.4.0] - 2026-12-17

### Added

- Colour in `hermes watch` and `hermes inbox`, from the Hermes palette: a
  bold green `HERMES` heading when the window opens, your own name in soft
  green (#8FCB9B), friends' names in soft pink (#E8A3C0), and dates, groups,
  events and hints in muted grey (#8B8F98). Message text keeps the
  terminal's colour. On Windows the console's ANSI support is switched on
  when needed, so colour works in cmd and PowerShell as well as Windows
  Terminal. Output that is not a terminal stays plain, and setting
  `NO_COLOR` turns colour off.

## [0.3.0] - 2026-12-17

### Added

- Invitations and chat requests. `hermes invite` prints the `hermes add` line a
  friend runs to add you. `hermes add` now also mails the new friend an
  invitation (`--no-hello` skips it), which reaches them as a chat request.
- `hermes requests` lists chat requests from people you have not accepted;
  `hermes accept <address> [--name <nickname>]` saves the sender as a friend
  and mails them an acceptance; `hermes ignore <address>` hides their
  requests for good. Ignored addresses are kept in the settings file.
- The chat window shows each new chat request once, with the bell, and adds
  `/accept` and `/ignore`; `/add` sends an invitation like `hermes add`.
  `hermes inbox` says when requests are waiting.
- Invitations and acceptances carry an `X-Hermes-Kind` header and are shown
  as events ("Bob added you on Hermes.", "Bob accepted your invitation.").
  Their text is written for mail apps too, so someone without Hermes can read
  how to accept.

### Changed

- Chat mail is shown only from accepted people (saved friends). `hermes
  inbox` no longer lists Hermes mail from strangers, and `hermes watch --all`
  no longer has an effect; it prints a note instead. Strangers can reach you
  only through a chat request, which shows their name and address but no
  text from the mail.

## [0.2.1] - 2026-12-17

### Fixed

- A message that arrives in `hermes watch` while a line is being typed no
  longer lands in the middle of that line. Input is now read by a line editor
  with a `> ` prompt: the message is printed above it on its own line and the
  typed text is drawn again below. Works in cmd, PowerShell and Windows
  Terminal. Earlier lines can be recalled with the up arrow, and Ctrl+D on an
  empty line stops the window.
- `hermes watch` renews IMAP IDLE every nine minutes instead of ten. Gmail
  resets connections left in IDLE for about ten minutes, which showed up as
  "could not end IMAP IDLE" followed by a reconnect.

## [0.2.0] - 2026-12-17

### Added

- `hermes watch` (alias `w`): a chat window that keeps one IMAP connection in
  IDLE and prints new chat messages as they arrive, in the inbox format, with
  the terminal bell (`--quiet` turns it off).
  - Only messages whose From address is a saved friend are shown; `--all`
    shows Hermes mail from anyone (ordinary mail stays friends-only).
  - IDLE is renewed every ten minutes; dropped connections are retried after
    5 s, doubling up to one minute, and messages that arrived meanwhile are
    shown after reconnecting. A rejected login stops the command.
- Sending from the chat window: a line starting with recipients (nicknames,
  group names, addresses or a comma list) sends the rest of the line, with the
  same rules as `hermes send`. Sent messages are printed in the inbox layout.
- Chat-window commands: `/to <recipients>` sets a default recipient (`/to`
  alone clears it), `@<recipients> <message>` sends elsewhere once, `/add
  <nickname> <address>`, `/group <name> <nick1,nick2>`, `/friends`, `/help` and
  `/quit`. Friends and groups added in the window are saved and take effect
  immediately.

### Fixed

- Replies written in Gmail or another mail app now appear in `hermes watch`
  and `hermes inbox`. Previously Hermes only looked for mail carrying its
  `X-Hermes-Version` header in the `Hermes` label, and chat mail had no
  `Reply-To`, so a plain reply went to the sender's plain address without the
  header and was never shown.
  - Chat mail sets `Reply-To` to the sender's `+hermes` address.
  - Hermes reads Gmail's "All Mail" folder (found by its `\All` attribute),
    falling back to the `Hermes` label, then `INBOX`.
  - Ordinary mail from saved friends is shown alongside Hermes mail, with
    quoted history removed; ordinary mail from anyone else is never shown,
    even with `--all`.

### Changed

- `hermes inbox` lists your own chat mail as sent lines, so the conversation
  reads in order.
- `hermes add` and `hermes group` share their save logic with `/add` and
  `/group`: the settings file is written before the change is applied in
  memory, so a failed save leaves everything as it was.
- The IMAP connect, folder, search and fetch steps are shared between
  `hermes inbox` and `hermes watch`.

## [0.1.0] - 2026-12-17

### Added

- `hermes setup [ADDRESS] [--name NICKNAME]`: stores the Gmail app password in
  the operating system keyring and saves the default account and the user's
  nickname, which is sent as the From display name.
- `hermes send` (alias `s`): sends one message to friend nicknames, group
  names or addresses; several recipients share one mail, and a named group is
  sent in the `X-Hermes-Group` header.
- `hermes inbox` (alias `i`): lists recent chat messages read-only, showing
  sender nicknames and marking group messages; control characters are removed
  before printing.
- `hermes add`, `hermes friends`, `hermes group` and `hermes remove` (alias
  `rm`) to manage friends, groups and saved app passwords.
- Settings in `hermes/config.toml` under the user configuration folder; the
  app password is never written there.
- MIT license.

[Unreleased]: https://github.com/arjun-k047/hermes/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/arjun-k047/hermes/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/arjun-k047/hermes/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/arjun-k047/hermes/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/arjun-k047/hermes/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/arjun-k047/hermes/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/arjun-k047/hermes/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/arjun-k047/hermes/releases/tag/v0.1.0
