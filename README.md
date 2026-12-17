# Hermes

Hermes is a one-to-one terminal messenger that carries plain-text chat messages as ordinary email through each person's own mail account. There is no Hermes server: both people run Hermes, and their mail provider delivers the messages.

**Status:** phase 1, a command-line prototype. Encryption, the chat screen and contact handling are planned for later phases.

## How it works

- Messages are sent over SMTP and read over IMAP, both with implicit TLS (rustls with the Mozilla root store).
- Every chat mail carries an `X-Hermes-Version: 1` header and the fixed subject `Hermes message`; threading uses the standard `Message-ID` and `In-Reply-To` headers.
- Chat mail is addressed to the recipient's `+hermes` plus address, so a mail filter can keep it out of the inbox and file it under a `Hermes` label.
- `hermes inbox` reads the `Hermes` folder read-only (falling back to `INBOX` if the label does not exist yet) and shows only mail that carries the Hermes header.

## Requirements

- A Gmail account with 2-Step Verification turned on, an app password created for Hermes, and IMAP access enabled in Gmail settings.
- Recommended: a Gmail filter for your `yourname+hermes@gmail.com` address that skips the inbox and applies the label `Hermes`.

## Usage

```sh
# Save your app password in the system keyring (prompted, not echoed)
hermes setup --account you@example.com

# Send a message; a plain address is sent to its +hermes form
hermes send --account you@example.com friend@example.com "Hello from Hermes"

# Show the 20 most recent chat messages
hermes inbox --account you@example.com
```

The account can also be set once with the `HERMES_ACCOUNT` environment variable.

## Security notes

- The app password is stored only in the operating system keyring (Windows Credential Manager or the Secret Service on Linux). It is never written to a file or printed.
- An app password grants access to the whole mailbox. It can be revoked at any time from your Google Account.
- In this phase messages are **not encrypted**: the mail provider stores them as readable text. Treat Hermes chat like ordinary email.

## Building

Requires a stable Rust toolchain.

```sh
cargo test
cargo build --release
```

On Windows the project builds with the `x86_64-pc-windows-gnu` target and a MinGW-w64 GCC on the `PATH` (needed to compile the *ring* cryptography crate). The resulting `hermes.exe` depends only on system DLLs.

## Roadmap

Version 1:

1. Command-line send and receive (this phase).
2. Contacts, invitations and local message history.
3. Terminal chat screen.
4. Published Linux and Windows release builds.

Planned later: OpenPGP end-to-end encryption, and in version 2 an optional real-time relay for near-instant delivery, with email as the fallback.
