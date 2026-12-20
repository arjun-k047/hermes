# End-to-end encryption

Status: built for 0.7. The encryption itself is in `src/seal.rs`, the keys are
managed in `src/keys.rs`, and `src/cloud.rs` and `src/transport.rs` use both for
Firebase and Gmail.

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
- **The messages on your computer.** `history.db` is readable text.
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

`cargo test -- seal:: keys::` covers both modules. `the_format_is_the_documented_one`
computes the key of a message again from the description above, so this page and
the code cannot drift apart unnoticed. The security rules for `/keys` and for the
length of sealed messages are tested with the others (see
[firebase.md](firebase.md)).
