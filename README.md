# Hermes

Hermes is a terminal messenger that carries plain-text chat messages, one-to-one or to a small group, as ordinary email through each person's own mail account. There is no Hermes server: both people run Hermes, and their mail provider delivers the messages.

**Status:** an early command-line prototype. It sends and lists chat messages, supports nicknames, friends, group messages and invitations, and has a live chat window that shows new messages as they arrive and sends what you type; see [Roadmap](#roadmap) for what is not built yet.

> **Note:** messages are currently sent as ordinary, unencrypted email, so your mail provider can read them. End-to-end encryption is planned.

## How it works

- Messages are sent over SMTP and read over IMAP, both with implicit TLS (rustls with the Mozilla root store).
- Every chat mail carries an `X-Hermes-Version: 1` header and the fixed subject `Hermes message`; threading uses the standard `Message-ID` and `In-Reply-To` headers.
- Chat mail is addressed to the recipient's `+hermes` plus address, so a mail filter can keep it out of the inbox and file it under a `Hermes` label.
- Chat mail sets `Reply-To` to the sender's `+hermes` address, so a friend who answers with an ordinary reply in Gmail or another mail app replies to the address Hermes reads.
- Hermes reads, read-only, the folder holding all mail (Gmail's "All Mail", found by its `\All` IMAP attribute), so it finds chat mail whether it was filed under the `Hermes` label or arrived in the inbox. Without such a folder it reads the `Hermes` label, then `INBOX`.
- It shows chat mail only from people you have accepted, that is, saved friends: their Hermes mail and their ordinary mail, such as a reply written in a mail app. An invitation from anyone else becomes a chat request, which you accept or ignore (see [Invitations and chat requests](#invitations-and-chat-requests)). For ordinary mail only the new text is shown: quoted lines (`>`) and everything from an "On … wrote:" or "-----Original Message-----" line onwards are dropped.
- `hermes inbox` lists mail from saved friends, and your own chat mail as sent lines, so the conversation reads in order. It also says when chat requests are waiting.
- Invitations and their acceptance are Hermes mails with an `X-Hermes-Kind: invite` or `X-Hermes-Kind: accept` header; ordinary chat messages carry no such header.
- `hermes watch` keeps an IMAP connection open with IDLE, so new chat mail is shown as soon as the server reports it, and sends lines typed into the same window.

## Requirements

- A Gmail account with 2-Step Verification turned on, an app password created for Hermes, and IMAP access enabled in Gmail settings.
- Gmail's **All Mail** must be visible over IMAP (Settings → See all settings → Labels → All Mail → "Show in IMAP"), which is Gmail's default. Hermes reads it to find both chat mail and replies from friends written in a mail app. If it is hidden, Hermes reads the `Hermes` label, then `INBOX`, and may miss replies filed elsewhere.
- Recommended: a Gmail filter for your `yourname+hermes@gmail.com` address that skips the inbox and applies the label `Hermes`.

## Usage

```sh
# Once: save your app password in the system keyring (prompted, not echoed),
# remember your address, and set the nickname others see (asked for, or --name)
hermes setup you@example.com --name "Alice"

# Print the line a friend runs to add you (they get it by any route you like)
hermes invite

# Save friends under short nicknames, and list them. Each new friend is sent an
# invitation, which shows up for them as a chat request (--no-hello skips it)
hermes add bob bob@example.com
hermes add carol carol@example.com
hermes friends

# See and answer chat requests from people you have not accepted yet
hermes requests
hermes accept dave@example.com
hermes ignore stranger@example.com

# Send a message; everything after the recipients is the message, no quotes needed
hermes s bob hello there
hermes s friend@example.com hello there

# Send one message to several people, or create a named group
hermes s bob,carol dinner at 8?
hermes group team bob,carol
hermes s team stand-up in 5 minutes

# Show the 20 most recent chat messages (-n to change the count)
hermes i

# Chat window: new messages from friends appear as they arrive, and lines you
# type are sent (/help inside, /quit or Ctrl+C to stop)
hermes w

# Remove a friend or group, or an address's saved app password
hermes rm bob
hermes rm you@example.com
```

`s`, `i`, `w` and `rm` are short for `send`, `inbox`, `watch` and `remove`. Addresses are sent to their `+hermes` form.

### Command reference

| Command | Alias | Arguments and options | What it does |
|---|---|---|---|
| `hermes setup` | | `[ADDRESS] [--name NICKNAME]` | Saves the app password in the keyring and remembers the address and your nickname (asked for if `--name` is not given). |
| `hermes send` | `s` | `RECIPIENTS MESSAGE...` | Sends one message; recipients are nicknames, group names or addresses, separated by commas. |
| `hermes inbox` | `i` | `[-n COUNT]` | Lists the most recent chat messages (20 by default). |
| `hermes watch` | `w` | `[--quiet / -q]` | Opens the chat window (see below). |
| `hermes add` | | `NICKNAME ADDRESS [--no-hello]` | Saves a friend and sends them an invitation, or changes an existing friend's address. |
| `hermes invite` | | | Prints the `hermes add` line a friend runs to add you. |
| `hermes requests` | | `[-n COUNT]` | Lists chat requests from people you have not accepted (looks through the 50 most recent invitations by default). |
| `hermes accept` | | `ADDRESS [--name NICKNAME]` | Saves the sender of a request as a friend and sends them an acceptance. |
| `hermes ignore` | | `ADDRESS` | Hides every chat request from an address. |
| `hermes friends` | | | Lists you, your friends and your groups. |
| `hermes group` | | `NAME NICK1,NICK2` | Creates or replaces a named group of saved friends. |
| `hermes remove` | `rm` | `NAME_OR_ADDRESS` | Removes a friend or group by name, or an address's saved app password. |

Every command also accepts `--account ADDRESS` (or `-a`) to use another account; `hermes --version` and `hermes --help` show the version and the built-in help.

### Chat window

`hermes watch` keeps one IMAP connection open with IDLE, so the server reports new mail as soon as it arrives, and prints each new chat message in the same format as `hermes inbox`, followed by the terminal bell. At the same time it reads lines typed into the window and sends them:

```text
bob hello there             send to a friend
bob,carol dinner at 8?      one mail to several people
gang movie tonight?         send to a named group
/to gang                    later lines go to gang without naming it (/to alone clears)
@bob see you there          send to someone else once while /to is set
/add dave dave@example.com  save a friend and invite them, as `hermes add` does
/group gang bob,carol       create or replace a group, as `hermes group` does
/friends                    list your friends and groups
/accept dave@example.com    accept a chat request (a nickname may follow)
/ignore x@example.com       hide chat requests from that address
/help                       list these commands
/quit                       stop (Ctrl+C also works)
```

Recipients follow the same rules as `hermes send`. Friends added with `/add` and groups created with `/group` are saved to the settings file and count immediately, without restarting the window: a new friend's messages are shown and they can be messaged, and a new group can be used as a recipient. A message to a group (`gang …`, `/to gang` or `@gang …`) is one mail with every member in `To` and the group name in the `X-Hermes-Group` header; incoming group messages show the group name. Each sent message is printed as `[date] <your nickname> → <recipients>: <text>`, so the conversation reads in order. An unknown nickname or a failed send prints an error and the window keeps running.

- Only messages whose From address is a saved friend are shown (group members are always saved friends), including ordinary replies written in a mail app, so the rest of your mailbox never appears. An invitation from anyone else is shown once as a chat request, with the bell, to answer with `/accept` or `/ignore`; their other mail is skipped silently. The `--all` option of earlier versions no longer has an effect. Your own mail is not shown again; the window prints what you send as you send it. The From address is not authenticated, so this keeps unwanted mail out of view rather than proving who sent a message.
- `--quiet` turns off the bell.
- The window opens with a green **HERMES** heading. Your own name is shown in soft green, friends' names in soft pink, and dates, groups and hints in muted grey; message text keeps your terminal's colour. `hermes inbox` uses the same colours. Colour is used only when output goes to a terminal, and is turned off by setting the `NO_COLOR` environment variable to any value (see https://no-color.org).
- IDLE is renewed every nine minutes, before Gmail drops an idle connection. If the connection drops anyway, Hermes reconnects after 5 s, doubling up to 1 minute, and shows any messages that arrived in between. A rejected login stops the command instead of retrying.
- Typing happens on a prompt line (`> `) at the bottom. A message that arrives while you are typing is printed above it on its own line, and what you had typed is drawn again below, ready to finish. The up arrow brings back earlier lines. This works in cmd, PowerShell and Windows Terminal as well as Unix terminals.
- Ctrl+D on an empty line also stops the window. When standard input is not a terminal, the window only watches. Watching never marks mail as read.

### Nicknames, friends and groups

- **Your nickname** is sent as the display name of your From address, so recipients see it in their inbox. Inbox shows a sender's own nickname when their mail carries one, otherwise your nickname for that friend, otherwise the address.
- **Friends** map a nickname (letters, digits, `-`, `_` or `.`) to an address. Recipients can be nicknames, group names or full addresses, separated by commas.
- **Group messages** are one mail with every recipient in `To`, so replies stay in one conversation. A message sent to a named group carries an `X-Hermes-Group` header; inbox marks group messages with the group name, or lists the other recipients.
- **`hermes remove`** removes a friend (also from every group; a group left empty is deleted) or a group by name. Given an address, it deletes that address's app password from the system keyring and, if it is the saved default account, clears the default. It reports what it removed, or that nothing was saved.

### Invitations and chat requests

Hermes shows chat only from people you have accepted. To start chatting:

1. You run `hermes invite` and send your friend the line it prints, for example `hermes add alice alice+hermes@example.com`, over any app.
2. Your friend runs that line: you are saved as their friend and Hermes mails you an invitation.
3. You see a chat request from them in `hermes requests`, at the end of `hermes inbox`, or in the chat window. `hermes accept <address>` (or `/accept`) saves them as your friend and mails them an acceptance, so the chat is open on both sides. `hermes ignore <address>` (or `/ignore`) hides their requests for good.

Adding someone with `hermes add` works the same way from your side: they get your invitation as a chat request. A request line shows only the sender's name and address, never text from the mail. An invitation is readable in an ordinary mail app too, and says how to accept, so a friend who has not installed Hermes yet still understands it. Requests are found by the `X-Hermes-Kind` header; the From address is not authenticated, so a request shows who the mail claims to be from.

Names and message text from other people are shown with control characters removed, so mail cannot send escape sequences to your terminal.

### Settings file

`hermes setup`, `hermes add`, `hermes group`, `hermes accept` and `hermes ignore` store your default account, nickname, friends, groups and ignored addresses in `hermes/config.toml` under your user configuration folder (`%APPDATA%` on Windows, `$XDG_CONFIG_HOME` or `~/.config` elsewhere). The app password is never stored there. To use another account for one command, pass `--account` before the recipients, or set the `HERMES_ACCOUNT` environment variable; both override the saved default.

## Security notes

- The app password is stored only in the operating system keyring (Windows Credential Manager or the Secret Service on Linux). It is never written to a file or printed.
- An app password grants access to the whole mailbox. It can be revoked at any time from your Google Account.
- Messages are currently sent as ordinary, **unencrypted** email: the mail provider can read them and stores them as readable text. Treat Hermes chat like ordinary email until OpenPGP encryption is added (see [Roadmap](#roadmap)).

## Building

Requires a stable Rust toolchain.

```sh
cargo test
cargo build --release
```

On Windows the project builds with the `x86_64-pc-windows-gnu` target and a MinGW-w64 GCC on the `PATH` (needed to compile the *ring* cryptography crate). The resulting `hermes.exe` depends only on system DLLs.

## Roadmap

Not built yet, roughly in order:

1. Firebase as a backend: live delivery through a Firebase Realtime Database, sign-in with Firebase Authentication, and Gmail kept as an optional fallback (design in [docs/firebase.md](docs/firebase.md)).
2. Local message history that survives a restart.
3. A setup wizard that checks the login and, for Gmail, writes a ready filter.
4. A full-screen terminal chat view.
5. Published Linux release builds (Windows builds are attached to the GitHub releases).
6. OpenPGP end-to-end encryption, using keys exported from OpenKeychain.
7. Hermes 2: an optional real-time relay on a phone, with email as the fallback.

## License

Hermes is released under the [MIT License](LICENSE).
