# Hermes

Hermes is a terminal messenger for plain-text chat, one-to-one or in a small group. Messages travel through Hermes on Firebase, a shared Firebase Realtime Database that delivers them live, or as ordinary email through each person's own Gmail account, or both: each message goes through Firebase when the recipient uses it, and by Gmail otherwise. See [Hermes on Firebase](#hermes-on-firebase).

**Status:** an early command-line prototype. It sends and lists chat messages, supports nicknames, friends, group messages and invitations, and has a live chat window in colour that shows new messages as they arrive and sends what you type, with `/r` to answer the last message; see [Roadmap](#roadmap) for what is not built yet.

> **Note:** chat is end-to-end encrypted since 0.7, with X25519 and ML-KEM-768 together. **This is experimental:** nobody outside the project has reviewed it, and the ML-KEM library has had no independent audit, so do not rely on it where a mistake would hurt someone. See [Encryption](#encryption).

## How it works

- With Hermes on Firebase, messages are written over HTTPS into each recipient's inbox in a Firebase Realtime Database, which streams them to the recipient's chat window as they arrive (see [Hermes on Firebase](#hermes-on-firebase)). The rest of this list is about the Gmail route.
- Messages are sent over SMTP and read over IMAP, both with implicit TLS (rustls with the Mozilla root store).
- Every chat mail carries an `X-Hermes-Version: 1` header and the fixed subject `Hermes message`; threading uses the standard `Message-ID` and `In-Reply-To` headers.
- The text of a chat mail is encrypted, and the sender's public key is in its `X-Hermes-Key` header (see [Encryption](#encryption)).
- Chat mail is addressed to the recipient's `+hermes` plus address, so a mail filter can keep it out of the inbox and file it under a `Hermes` label.
- Chat mail sets `Reply-To` to the sender's `+hermes` address, so a friend who answers with an ordinary reply in Gmail or another mail app replies to the address Hermes reads.
- Hermes reads, read-only, the folder holding all mail (Gmail's "All Mail", found by its `\All` IMAP attribute), so it finds chat mail whether it was filed under the `Hermes` label or arrived in the inbox. Without such a folder it reads the `Hermes` label, then `INBOX`.
- It shows chat mail only from people you have accepted, that is, saved friends: their Hermes mail and their ordinary mail, such as a reply written in a mail app. An invitation from anyone else becomes a chat request, which you accept or ignore (see [Invitations and chat requests](#invitations-and-chat-requests)). For ordinary mail only the new text is shown: quoted lines (`>`) and everything from an "On … wrote:" or "-----Original Message-----" line onwards are dropped.
- `hermes inbox` lists mail from saved friends, and your own chat mail as sent lines, so the conversation reads in order. It also says when chat requests are waiting.
- Invitations and their acceptance are Hermes mails with an `X-Hermes-Kind: invite` or `X-Hermes-Kind: accept` header; ordinary chat messages carry no such header.
- `hermes watch` keeps an IMAP connection open with IDLE, so new chat mail is shown as soon as the server reports it, and sends lines typed into the same window.

## Requirements

For Hermes on Firebase: an email address you can receive mail at (to verify it once), and a copy of Hermes that knows the Hermes Firebase project (release builds do; see [Building](#building)). Nothing else.

For Gmail, as well or instead:

- A Gmail account with 2-Step Verification turned on, an app password created for Hermes, and IMAP access enabled in Gmail settings.
- Gmail's **All Mail** must be visible over IMAP (Settings → See all settings → Labels → All Mail → "Show in IMAP"), which is Gmail's default. Hermes reads it to find both chat mail and replies from friends written in a mail app. If it is hidden, Hermes reads the `Hermes` label, then `INBOX`, and may miss replies filed elsewhere.
- Recommended: a Gmail filter for your `yourname+hermes@gmail.com` address that skips the inbox and applies the label `Hermes`.

## Usage

```sh
# The first time: run Hermes on its own and answer its questions. It sets up
# Hermes on Firebase, and Gmail if you want it (checking the login first and
# writing a Gmail filter file). Afterwards it says which account is in use.
hermes

# Or set up step by step: create your Hermes account (or sign in to it) with a
# Hermes password, verify your address by email, and set the nickname others see
hermes setup --firebase you@example.com --name "Alice"

# Optional: also use Gmail, for friends who are not on Hermes yet (asks for an
# app password; see Requirements)
hermes setup you@example.com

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

# Check that nobody reads along: compare the number it shows with your friend's
hermes verify bob

# Show the 20 most recent chat messages (-n to change the count)
hermes i

# Chat window: new messages from friends appear as they arrive, and lines you
# type are sent (/help inside, /quit or Ctrl+C to stop)
hermes w

# Remove a friend or group, or an address's saved app password and sign-in
hermes rm bob
hermes rm you@example.com

# Sign out on this computer, or end every sign-in of the account, also copies
# made elsewhere, by choosing a new Hermes password
hermes sign-out
hermes sign-out --everywhere

# Use another account for one command, or for every command in this window
hermes -a other@example.com inbox
set HERMES_ACCOUNT=other@example.com          (cmd)
$env:HERMES_ACCOUNT = "other@example.com"     (PowerShell)

# Delete your Hermes account and everything it stored on Firebase
hermes delete-account
```

`s`, `i`, `w` and `rm` are short for `send`, `inbox`, `watch` and `remove`. Addresses are sent to their `+hermes` form.

### Command reference

| Command | Alias | Arguments and options | What it does |
|---|---|---|---|
| `hermes` | | | With no account set up yet, runs the setup wizard: your address, Hermes on Firebase, and optionally Gmail. For Gmail it explains 2-Step Verification, app passwords and IMAP, logs in to IMAP and SMTP before saving anything and names the step that failed, and writes `hermes-filter.xml` next to the settings for Gmail's Import filters. Once an account is set up, it says which one is the default. |
| `hermes setup` | | `[ADDRESS] [--name NICKNAME] [--firebase] [--default]` | With `--firebase`, signs up or signs in to Hermes on Firebase and verifies the address by email; without it, saves a Gmail app password. Either way remembers the address and its nickname (asked for if `--name` is not given). The first account set up becomes the default; `--default` makes a later one the default. |
| `hermes send` | `s` | `[--plain] RECIPIENTS MESSAGE...` | Sends one message, encrypted; recipients are nicknames, group names or addresses, separated by commas. `--plain`, before the recipients, sends readable text. |
| `hermes verify` | | `FRIEND` | Shows the safety number for a friend and asks whether it is the same on their side. |
| `hermes key` | | `export [--history]`, `import [--history]` or `reset` | Prints your secret key, takes one printed on another computer, or makes a new one. `export --history` and `import --history` do the same with the key of the message history on this computer. |
| `hermes inbox` | `i` | `[-n COUNT]` | Lists the most recent chat messages (20 by default). |
| `hermes watch` | `w` | `[--quiet / -q]` | Opens the chat window (see below). |
| `hermes add` | | `NICKNAME ADDRESS [--no-hello]` | Saves a friend and sends them an invitation, or changes an existing friend's address. |
| `hermes invite` | | | Prints the `hermes add` line a friend runs to add you. |
| `hermes requests` | | `[-n COUNT]` | Lists chat requests from people you have not accepted (looks through the 50 most recent invitations by default). |
| `hermes accept` | | `ADDRESS [--name NICKNAME]` | Saves the sender of a request as a friend and sends them an acceptance. |
| `hermes ignore` | | `ADDRESS` | Hides every chat request from an address. |
| `hermes friends` | | | Lists you, your friends and your groups. |
| `hermes group` | | `NAME NICK1,NICK2` | Creates or replaces a named group of saved friends. |
| `hermes remove` | `rm` | `NAME_OR_ADDRESS` | Removes a friend or group by name, or an address's saved app password and Hermes sign-in. Removing a friend also stops Firebase from letting their messages into the inbox of the account in use. |
| `hermes sign-out` | | `[--everywhere]` | Removes the Hermes sign-in of the account in use from this computer. With `--everywhere`, asks for the current and a new Hermes password instead: changing the password ends every sign-in of the account, on every computer, and this one stays signed in with the new password. |
| `hermes delete-account` | | `[--yes]` | Deletes the Hermes account in use on Firebase: its messages there, the friends it accepted, the account itself and its sign-in on this computer. The history on this computer stays. Asks you to type the address first (unless `--yes`), and may ask for the Hermes password once. Messages it sent stay with their recipients. |

Every command also accepts `--account ADDRESS` (or `-a`) to use another account; `hermes --version` and `hermes --help` show the version and the built-in help.

### Chat window

`hermes watch` streams your Hermes inbox on Firebase and, when Gmail is set up, keeps one IMAP connection open with IDLE, so new messages appear as soon as they arrive. It prints each one in the same format as `hermes inbox`, followed by the terminal bell. At the same time it reads lines typed into the window and sends them:

```text
bob hello there             send to a friend
bob,carol dinner at 8?      one mail to several people
gang movie tonight?         send to a named group
/to gang                    later lines go to gang without naming it (/to alone clears)
@bob see you there          send to someone else once while /to is set
/r sounds good              answer whoever wrote the last message (a group message: the whole group)
/add dave dave@example.com  save a friend and invite them, as `hermes add` does
/group gang bob,carol       create or replace a group, as `hermes group` does
/verify bob                 show the number to compare with bob; `/verify bob yes` confirms it
/plain bob hello            send without encryption
/friends                    list your friends and groups
/accept dave@example.com    accept a chat request (a nickname may follow)
/ignore x@example.com       hide chat requests from that address
/help                       list these commands
/quit                       stop (Ctrl+C also works)
```

Recipients follow the same rules as `hermes send`, and one more: the name the window shows on a friend's messages works too, in any case, even when you saved them under another nickname (a friend saved as `bob` who signs as `Bobby` can be answered with `Bobby hi`). If that name could mean two people, the window says so instead of guessing; names with spaces cannot be typed as one word, so use the saved nickname for those. Friends added with `/add` and groups created with `/group` are saved to the settings file and count immediately, without restarting the window: a new friend's messages are shown and they can be messaged, and a new group can be used as a recipient. A message to a group (`gang …`, `/to gang` or `@gang …`) reaches every member as one message that names the group (on Firebase, a copy in each member's inbox; by Gmail, one mail with every member in `To` and the group name in the `X-Hermes-Group` header); incoming group messages show the group name. Each sent message is printed as `[date] <your nickname> → <recipients>: <text>`, so the conversation reads in order. An unknown nickname or a failed send prints an error and the window keeps running.

- Only messages whose From address is a saved friend are shown (group members are always saved friends), including ordinary replies written in a mail app, so the rest of your mailbox never appears. An invitation from anyone else is shown once as a chat request, with the bell, to answer with `/accept` or `/ignore`; their other mail is skipped silently. The `--all` option of earlier versions no longer has an effect. Your own mail is not shown again; the window prints what you send as you send it. The From address alone proves nothing, so this keeps unwanted mail out of view rather than proving who sent a message; a mail whose sender Gmail did not confirm is marked `(sender not verified by Gmail)` (see [Security notes](#security-notes)).
- `/r` uses your saved group only if the writer is in it; otherwise it answers the writer and the other recipients of the message.
- `--quiet` turns off the bell.
- The window opens with a green **HERMES** heading. Your own name is shown in soft green, friends' names in soft pink, and dates, groups and hints in muted grey; message text keeps your terminal's colour. `hermes inbox` uses the same colours. Colour is used only when output goes to a terminal, and is turned off by setting the `NO_COLOR` environment variable to any value (see https://no-color.org).
- If the connection to Firebase or Gmail drops, Hermes reconnects after 5 s, doubling up to 1 minute, and shows any messages that arrived in between. A rejected login or sign-in stops the command instead of retrying. With Gmail, IMAP IDLE is renewed every nine minutes, before Gmail drops an idle connection.
- Typing happens on a prompt line (`> `) at the bottom. A message that arrives while you are typing is printed above it on its own line, and what you had typed is drawn again below, ready to finish. The up arrow brings back earlier lines. This works in cmd, PowerShell and Windows Terminal as well as Unix terminals.
- Ctrl+D on an empty line also stops the window. When standard input is not a terminal, the window only watches. Watching never marks mail as read.

### Encryption

Hermes encrypts chat on your computer for each recipient, and only they can read it. There is nothing to set up: your key is made and shared the first time you open Hermes 0.7. How it works, and what it does not protect: [docs/encryption.md](docs/encryption.md).

- **Both sides need 0.7.** A friend who has not opened it yet has no key. Hermes then sends nothing and says so, instead of sending readable text. `hermes send --plain peter hello` sends it anyway.
- **By Gmail**, keys travel with Hermes mails, so each side needs one mail from the other first; an invitation and its acceptance are enough. A friend who reads mail in an ordinary app can be reached with `--plain` only.
- **Compare numbers once.** `hermes verify peter` shows 60 digits. Peter runs `hermes verify bruce` and sees the same ones, unless somebody in between gave you a false key. Compare them on a call or in person, not over Hermes.
- **When a key changes**, Hermes says so loudly, sends that friend nothing and keeps their new messages closed until you have compared numbers again. The usual reason is that they ran `hermes key reset`.
- **A second computer** needs the same key: `hermes key export` on the first, `hermes key import` on the second. Until then it cannot read or send encrypted chat, and the messages wait. Whoever has the exported key can read your messages, so do not send it to anyone.
- Messages marked `(not encrypted)` arrived as readable text, from an older Hermes, with `--plain` or from a mail app. Anyone with access to the database or the mailbox could have read or changed them.

### Nicknames, friends and groups

- **Your nickname** is sent with every message (by Gmail, as the display name of your From address), so recipients see it. Hermes shows a sender's own nickname when their message carries one, otherwise your nickname for that friend, otherwise the address. If that name belongs to someone else you know here (another friend, a group or you), who really sent it follows in brackets, as in `Carol (bob)`.
- **Friends** map a nickname (letters, digits, `-`, `_` or `.`) to an address. Recipients can be nicknames, group names or full addresses, separated by commas.
- **Group messages** are one mail with every recipient in `To`, so replies stay in one conversation. A message sent to a named group carries an `X-Hermes-Group` header; inbox marks group messages with the group name, or lists the other recipients.
- **`hermes remove`** removes a friend (also from every group; a group left empty is deleted) or a group by name. Given an address, it deletes that address's app password and Hermes sign-in from the system keyring and, if it is the saved default account, clears the default. It reports what it removed, or that nothing was saved.

### Invitations and chat requests

Hermes shows chat only from people you have accepted. To start chatting:

1. You run `hermes invite` and send your friend the line it prints, for example `hermes add alice alice+hermes@example.com`, over any app.
2. Your friend runs that line: you are saved as their friend and Hermes sends you an invitation (through Firebase when you use it, otherwise by email).
3. You see a chat request from them in `hermes requests`, at the end of `hermes inbox`, or in the chat window. `hermes accept <address>` (or `/accept`) saves them as your friend and sends them an acceptance, so the chat is open on both sides. `hermes ignore <address>` (or `/ignore`) hides their requests for good.

Adding someone with `hermes add` works the same way from your side: they get your invitation as a chat request. A request line shows only the sender's name and address, never text from the mail. An invitation sent by email is readable in an ordinary mail app too, and says how to accept, so a friend who has not installed Hermes yet still understands it. Invitations are marked as such (a `kind` on Firebase, the `X-Hermes-Kind` header in mail). On Firebase the sender's address is checked against their verified sign-in; in mail a request shows who the mail claims to be from, marked `(sender not verified by Gmail)` when Gmail did not confirm it.

Names and message text from other people are shown with control and invisible characters removed, so they cannot send escape sequences to your terminal or disguise a name. Names stay on one line, and later lines of a message are indented, so a message cannot imitate one from somebody else. Text longer than 10,000 characters (possible only by mail) is cut, and says so. Mail naming more than one sender is skipped. A request from an address with characters a shell could act on is shown without a command to copy; answer it in the chat window.

### Hermes on Firebase

```sh
# Once: create your Hermes account (or sign in to it) and verify your address
hermes setup --firebase you@example.com --name "Alice"
```

Setup asks for a Hermes password (it is not your Gmail password; a new one needs at least 12 characters), creates the account if there is none, and sends a verification email; open the link in it and press Enter. Hermes keeps only a sign-in token in the system keyring, never the password. If the address already has an account with another password, setup offers to send a password-reset email.

After that, every command works as before:

- A message to a friend who uses Hermes on Firebase goes into their Hermes inbox and appears in their chat window within a second or two. Friends who do not use it yet get the message by Gmail when Gmail is set up; otherwise Hermes says who could not be reached.
- Each person's inbox can be read only by them. A message is let into it only from someone they have accepted (saved as a friend), except invitations, which arrive as chat requests, as with mail. `hermes add`, `hermes accept` and the chat window record the people you accept, and the chat window catches up on friends who joined later.
- A message through Firebase can be up to 4000 characters long and go to at most 50 people; anything more is refused before it is sent.
- `hermes inbox` and `hermes requests` show messages from both Firebase and Gmail, in time order.
- Messages from Firebase are kept in a history on your computer and deleted from the database once they are there. The chat window opens with the latest of them. If you use one account on two computers, each message stays on the one that collects it first.
- Someone you have not accepted can have one chat request waiting for you. It stays until you accept it; if you ignore it, it keeps its place and no other comes from them.

How it works, the data layout and the security rules: [docs/firebase.md](docs/firebase.md).

### Settings file

`hermes setup`, `hermes add`, `hermes group`, `hermes accept` and `hermes ignore` store your default account, nickname, friends, groups and ignored addresses in `hermes/config.toml` under your user configuration folder (`%APPDATA%` on Windows, `$XDG_CONFIG_HOME` or `~/.config` elsewhere). The nickname of the default account is `name`; other accounts used on the same computer keep theirs under `[names]`, so each sends under its own nickname. A `[firebase]` section may set `api_key` and `database_url` to use another Firebase project; whether an account is signed in to Hermes is decided by its sign-in in the keyring. The app password and the Hermes sign-in are never stored there. To use another account for one command, pass `--account` before the recipients, or set the `HERMES_ACCOUNT` environment variable; both override the saved default. The file can be edited by hand; if a name or address in it cannot be used, Hermes says which and changes nothing.

## Security notes

- The app password is stored only in the operating system keyring (Windows Credential Manager or the Secret Service on Linux). It is never written to a file or printed.
- An app password grants access to the whole mailbox. It can be revoked at any time from your Google Account.
- The Hermes sign-in is a Firebase refresh token, kept in the same keyring under the service name `hermes-firebase`. The Hermes password itself is not stored. `hermes sign-out` and `hermes remove <address>` delete the token here, but Firebase cannot cancel a single token, so a copy taken from this computer would keep working. `hermes sign-out --everywhere` ends every token of the account by changing the Hermes password; a sign-in that was open elsewhere can still read for up to an hour, until its current ID token expires.
- New Hermes passwords need at least 12 characters. Hermes checks this itself; Firebase's own minimum is 6 unless the project's password policy asks for more.
- A mail is marked `(sender not verified by Gmail)` unless Gmail's own `Authentication-Results` header (the topmost one from `mx.google.com`; lower ones came with the mail and can be written by anyone) reports a DMARC pass, or a DKIM signature, for the domain of the From address. An SPF pass alone does not count, because it checks a different address than the one shown. Mail from Firebase is never marked: Firebase knows its senders by their sign-in.
- Chat is end-to-end encrypted (see [Encryption](#encryption)). Google and the owner of the Firebase project can still see who writes to whom and when, and an invitation's nickname and address. If your key is stolen, recorded messages to you can be read with it.
- Your encryption key is in the system keyring under the service name `hermes-keys`. `hermes remove` and `hermes delete-account` leave it there; `hermes key reset` replaces it.
- All connections use TLS: IMAP and SMTP with implicit TLS, and HTTPS to Firebase; the HTTP client refuses plain HTTP. Firebase takes the sign-in token as part of the request address, so Hermes leaves addresses out of the errors it shows.
- Firebase holds a message only until the recipient's Hermes collects it; then it is saved on their computer and deleted from the database. A chat request waits there until it is answered. The history file, `history.db` in the settings folder, is encrypted with a key of its own, in the system keyring under the service name `hermes-history`. A copy of the file alone shows no text, names or friends' addresses; a program running as you can still read it. If the key is lost, so is the history: `hermes key export --history` prints it for a backup.
- Planned work on these and other known gaps is ranked in the [Roadmap](#roadmap).

## Building

Requires a stable Rust toolchain.

```sh
cargo test
cargo build --release
```

On Windows the project builds with the `x86_64-pc-windows-gnu` target and a MinGW-w64 GCC on the `PATH` (needed to compile the *ring* cryptography crate). The resulting `hermes.exe` depends only on system DLLs.

To build in the Firebase project, so users do not have to set it, set two variables when building (neither value is secret; the project's security rules decide who can read what):

```sh
HERMES_FIREBASE_API_KEY=<Web API key> HERMES_FIREBASE_DATABASE_URL=https://<project>-default-rtdb.<region>.firebasedatabase.app cargo build --release
```

To test it harder, with [Node.js](https://nodejs.org) installed:

```sh
node scripts/attack.mjs         # attack Hermes and print what was tried and how it answered
node scripts/break-checks.mjs   # remove each security check in turn; a test must notice
node scripts/check-rules.mjs <java> <emulator.jar>   # the database rules on Google's emulator
```

`cargo test -- --ignored live_project`, with the same variables set, checks a build against the real project without creating anything.

## Roadmap

Done so far (details in [CHANGELOG.md](CHANGELOG.md)):

- **0.1** sending and reading over Gmail; **0.2** the live chat window, friends and groups; **0.3** invitations and the accept list; **0.4** colour; **0.5** Hermes on Firebase, `/r`, several accounts on one computer and `hermes delete-account`; **0.5.1** security and reliability fixes; **0.5.2** stricter database rules; **0.6** messages deleted from Firebase once delivered, history only on your computer, one waiting invitation per sender; **0.7** hybrid post-quantum end-to-end encryption; **0.8** `hermes sign-out --everywhere`, 12-character Hermes passwords and a warning on mail whose sender Gmail did not confirm; **0.9** a setup wizard; **0.10** the message history on your computer encrypted.

Planned, in order. Security comes first, ranked by who could use the gap and what they would gain:

| Version | What | Why at this place |
|---|---|---|
| 0.8 | Sign-in and sender checks: released in 0.8.0 except the API key restriction, a setting in the Firebase project that is not made yet | These need a stolen token, a guessed password or a forged mail, so they affect fewer people than the rows above |
| 0.9 | A setup wizard: released in 0.9.0; still to do is a run by a new user with a real Gmail account | |
| 0.11 | A full-screen terminal chat view: chat list, open chat and prompt | |
| 0.12 | Published Linux release builds next to the Windows ones, with one checksums file | |
| 1.0 | Hermes 1: everything above tested with friends on Windows and Linux | |
| 2.0 | Hermes 2: an optional real-time relay on a phone, with Firebase and email as the fallback | |

Not planned yet: keeping recorded messages secret when a key is stolen later (forward secrecy), which needs keys that change often; and a review of the encryption by someone outside the project.

## License

Hermes is released under the [MIT License](LICENSE).
