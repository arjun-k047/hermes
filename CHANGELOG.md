# Changelog

All notable changes to Hermes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/arjun-k047/hermes/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/arjun-k047/hermes/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/arjun-k047/hermes/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/arjun-k047/hermes/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/arjun-k047/hermes/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/arjun-k047/hermes/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/arjun-k047/hermes/releases/tag/v0.1.0
