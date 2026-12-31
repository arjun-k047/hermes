# End-to-end encryption

Status: built for 0.7. The encryption itself is in `src/seal.rs`, the keys are
managed in `src/keys.rs`, and `src/cloud.rs` and `src/transport.rs` use both for
Firebase and Gmail. The history on your computer is encrypted separately, by
`src/history_key.rs`; see [The history on your computer](#the-history-on-your-computer).

Nobody outside this project has reviewed the design or the code. The `ml-kem`
crate says it has never been independently audited, which is one reason it is
combined with X25519 rather than used alone. Do not rely on Hermes where being
wrong about this would hurt someone.

## What it protects

| Who | What they can do |
|---|---|
| Google, or whoever can open the database or a mailbox | See who writes to whom, when, and about how much. Not the text, the group name or the nickname of the sender. |
| The same, changing what they hold | Drop a message or hold it back; on Firebase a late one shows the time it was let through. A changed, moved or invented one does not open, and a repeated one is not shown again. (By mail, a repeated one is listed once, but a window opened later rings for it again, with its old date.) |
| The same, handing out false keys | Read along from the first message, until the two people compare their safety number. After that, or after a first honest contact, a false key counts as a changed one and stops everything until it is confirmed. |
| Someone who records messages now and has a quantum computer later | Nothing, while ML-KEM-768 holds. |
| Someone who finds a break in ML-KEM | Nothing, while X25519 holds. |

What it does not protect:

- **Old messages after a key is stolen.** A key is used until it is replaced.
  Someone who has recorded encrypted messages and later steals the recipient's key
  can read them (there is no forward secrecy). Firebase deletes each message once
  it is delivered; Gmail does not.
- **A stolen recipient's key** also lets the thief write to that person in the
  name of others. It does not let them write to anybody else.
- **The messages on your computer from programs you run.** `history.db` is
  encrypted, but its key is in the system keyring, which opens for everything
  that runs as you.
- **Invitations and their acceptance.** Their text is written by Hermes and is
  the same for everyone, apart from the sender's nickname and address.
- **Proof for others.** Both people can compute the key of a message, so the
  recipient knows who wrote it but cannot prove it to a third person.

## Keys

An account has one identity: an X25519 key and an ML-KEM-768 key, made on the
first run. The secret half (32 + 64 bytes) is in the system keyring under the
service name `hermes-keys`. The public half (32 + 1184 bytes, 1622 characters of
URL-safe base64) is at `/keys/<uid>` in the database, where every verified user
can read it and only its owner can write it. Hermes mails carry it in the
`X-Hermes-Key` header.

A second computer does not make a key of its own. `hermes key export` prints the
secret key on the first one and `hermes key import` takes it on the second.
Until then encrypted messages stay in the database. `hermes key reset` makes a
new key when the old one is lost or may have been stolen.

### Trusting the key of a friend

The first key seen for an address is trusted, and kept in `keys.db` next to the
settings file. When another one appears, Hermes

- sends that person nothing,
- keeps messages sealed with the new key, but does not open them, and
- says that the key has changed.

`hermes verify <friend>` shows the safety number for the key used now and asks
whether it is the same on the other side. Confirming it trusts that key and opens
the messages that waited.

For mail, a key older than the trusted one is ignored, so reading old mail after
a friend made a new key raises no alarm. The date of a mail is written by its
sender.

### Safety number

60 digits in 12 groups, the same for both people. Each person has half of them,
the lower address first. A half is made from

```text
SHA-512("hermes safety number v1" || length of address || address || public key)
```

by taking six times five bytes as a number and keeping its last five digits.
Lengths are 8 bytes, big-endian. Addresses are in lower case without a plus tag.

## A message

Sealed separately for each recipient. `B` is the sender, `P` the recipient:

```text
e               a new X25519 key, for this message only
ct, s           ML-KEM-768 encapsulation to P
secret          X25519(e, P) || X25519(B, P) || s
key || nonce    HKDF-SHA256(salt: none, ikm: secret,
                  info: "hermes end-to-end encryption v1" || B's public key
                        || P's public key || e's public key || ct), 32 + 12 bytes
sealed          ChaCha20-Poly1305(key, nonce, content, context)
```

- `X25519(e, P)` and `s` each keep the message secret while the other is broken.
- `X25519(B, P)` can be computed by the two of them only, so a message that opens
  was written by B. This part is not protected against a quantum computer; one
  would have to exist when the message is delivered, not later.
- An X25519 result that does not depend on the secret key is refused.
- The context is the message ID, the sender's address and every recipient's
  address, each with its length in front. On Firebase the ID is
  `<sender's uid>/<push ID>`. The history takes only one message with the same
  sender and ID, so a repeated one is not shown twice.
- The content is the time by the sender's clock (8 bytes, big-endian, seconds since
  1970), the sender's nickname and the group, each after one byte with its length
  (0 for none), and then the text. The time is shown for mail, whose own date can
  be changed on the way.

As text, in the `body` of a message in the database:

```text
"hermes1." || base64url( B's key ID (8) || P's key ID (8) || e's public key (32) || ct (1088) || sealed )
```

A key ID is the start of the SHA-256 hash of a public key. It tells a message for
another key from a damaged one.

A mail has one such line for each recipient and one for the sender, who reads
their own mail back from the mailbox, after a first line that says what it is.

## The history on your computer

Messages that came through Firebase are kept in `history.db`, next to the
settings file. Each one is encrypted with a random 256-bit key, which is in the
system keyring under the service name `hermes-history` and is shared by the
accounts on the computer:

```text
nonce           24 random bytes
context         "hermes history v1" || account || sender's uid || message ID,
                  the last three each with its length in front (8 bytes, big-endian)
stored          nonce || XChaCha20-Poly1305(key, nonce, message, context)
```

**Against a quantum computer.** What a quantum computer breaks is the key
exchange of today, and there is none here: the key is made and used on the same
computer. Searching for a 256-bit key takes a quantum computer about 2^128 steps
(Grover's algorithm). ML-KEM would add nothing, because its secret key would be
in the same keyring.

| Who | What they can do |
|---|---|
| Someone with a copy of `history.db`: a backup, a synced folder, a disk taken out of the computer | See your own addresses, the user IDs of senders, and the time, direction, kind and rough length of each message. Not the text, names, groups or the addresses of others. |
| The same, changing the file | Delete a message, or change its time or kind in the list. A changed text, or one moved to another sender, does not open and is not shown. |
| Someone with the file and the keyring: a program running as you, or a whole disk whose Windows password they know | Read everything. |

Without the key nobody can read the history, you included. `hermes key export
--history` prints it for a backup and `hermes key import --history` takes it
back. It is needed when the file is moved to another computer. `hermes key reset`
does not touch it. When the key is missing or another one is there, Hermes says so
and changes nothing.

**A history from before 0.10** is encrypted the first time it is opened, in one
transaction: every message is checked to open again before the readable ones are
dropped, and if anything fails the file stays as it was. Afterwards the file holds
no readable message, but copies made earlier still do, and so may parts of the
disk that the file system has freed. Disk encryption such as BitLocker covers
those. An older Hermes cannot open the file any more.

## Sending without encryption

Chat is never sent as readable text by itself. When one recipient has no key, or
a changed one, nobody gets the message and Hermes says why. `hermes send --plain`
and `/plain` in the chat window send readable text on purpose, for example to a
friend with an older Hermes. Chat that arrives unencrypted is marked
`(not encrypted)`.

## Tests

`scripts/attack.mjs` attacks the real client with a hostile database and a hostile
mailbox and prints what was tried and how Hermes answered (`src/attacks.rs`). The
same attacks run with every `cargo test`. `scripts/break-checks.mjs` removes one
security check at a time and fails unless a test notices.
`scripts/check-rules.mjs` runs the security rules on Google's database emulator.

`cargo test -- seal:: keys:: history` covers these modules. `the_format_is_the_documented_one`
computes the key of a message again from the description above, so this page and
the code cannot drift apart unnoticed. The security rules for `/keys` and for the
length of sealed messages are tested with the others (see
[firebase.md](firebase.md)).
