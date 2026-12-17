# Changelog

All notable changes to Hermes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/arjun-k047/hermes/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/arjun-k047/hermes/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/arjun-k047/hermes/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/arjun-k047/hermes/releases/tag/v0.1.0
