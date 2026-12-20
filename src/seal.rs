//! End-to-end encryption of chat messages: the parts that need no network
//! and store nothing.
//!
//! Each account has an [`Identity`], made of an X25519 key and an ML-KEM-768
//! key. [`seal`] encrypts a message for one recipient; [`open`] decrypts it.
//! The design is explained in `docs/encryption.md`; in short, the key of a
//! message comes from three shared secrets, combined with HKDF-SHA256:
//!
//! - X25519 between a key made for this one message and the recipient's key,
//! - ML-KEM-768 to the recipient's key, so the message stays secret while
//!   either of the two exchanges holds,
//! - X25519 between the sender's and the recipient's own keys, which only
//!   those two can compute and which therefore shows who wrote the message.
//!
//! The text is encrypted with ChaCha20-Poly1305. The message ID, the sender's
//! address and the list of recipients are authenticated with it, so a sealed
//! message cannot be passed off as another one.

use std::fmt;

use anyhow::{Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

use crate::config::base_address;

/// Starts every sealed message. The number changes with the format.
const PREFIX: &str = "hermes1.";
/// Starts a secret key written as text.
const SECRET_PREFIX: &str = "hermes-key1.";
/// Sets the keys of this format apart from any other use of the same secrets.
const LABEL: &[u8] = b"hermes end-to-end encryption v1";

const X25519_LEN: usize = 32;
const KEM_KEY_LEN: usize = 1184;
const KEM_CIPHERTEXT_LEN: usize = 1088;
const PUBLIC_LEN: usize = X25519_LEN + KEM_KEY_LEN;
/// An X25519 secret and the 64-byte seed of an ML-KEM key.
const SECRET_LEN: usize = X25519_LEN + 64;
const KEY_ID_LEN: usize = 8;
const CHECKSUM_LEN: usize = 4;
const HEADER_LEN: usize = 2 * KEY_ID_LEN + X25519_LEN + KEM_CIPHERTEXT_LEN;

/// Length of a public key written as text. The security rules ask for it.
#[cfg(test)]
pub const PUBLIC_TEXT_LEN: usize = (PUBLIC_LEN * 4).div_ceil(3);

/// Names a public key inside a sealed message, so that a message for or from
/// another key is told apart from a damaged one.
type KeyId = [u8; KEY_ID_LEN];

/// The public keys of an account, which others encrypt to.
#[derive(Clone)]
pub struct PublicKeys {
    bytes: Vec<u8>,
    exchange: PublicKey,
    kem: EncapsulationKey,
}

impl PublicKeys {
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() == PUBLIC_LEN, "an encryption key has the wrong length");
        let (exchange, kem) = bytes.split_at(X25519_LEN);
        let exchange = PublicKey::from(<[u8; X25519_LEN]>::try_from(exchange)?);
        let Ok(kem) = EncapsulationKey::new(kem.try_into()?) else { bail!("an encryption key is not valid") };
        Ok(Self { bytes: bytes.to_vec(), exchange, kem })
    }

    /// Reads keys written by [`PublicKeys::to_text`].
    pub fn from_text(text: &str) -> Result<Self> {
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(text) else { bail!("an encryption key is not readable") };
        Self::from_bytes(&bytes)
    }

    pub fn to_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.bytes)
    }

    /// These keys with another X25519 key.
    #[cfg(test)]
    pub fn with_exchange(&self, exchange: [u8; X25519_LEN]) -> Self {
        Self::from_bytes(&[&exchange, &self.bytes[X25519_LEN..]].concat()).unwrap()
    }

    fn id(&self) -> KeyId {
        Sha256::digest(&self.bytes)[..KEY_ID_LEN].try_into().expect("a hash is longer")
    }
}

impl PartialEq for PublicKeys {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for PublicKeys {}

impl fmt::Debug for PublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKeys({:02x?})", self.id())
    }
}

/// The secret keys of an account.
pub struct Identity {
    secret: Zeroizing<[u8; SECRET_LEN]>,
    exchange: StaticSecret,
    kem: DecapsulationKey,
    public: PublicKeys,
}

impl Identity {
    /// Makes new keys from the system's random numbers.
    pub fn generate() -> Result<Self> {
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        if let Err(error) = getrandom::fill(&mut *secret) {
            bail!("the system gave no random numbers for a new key: {error}");
        }
        Ok(Self::from_secret(secret))
    }

    pub fn from_secret(secret: Zeroizing<[u8; SECRET_LEN]>) -> Self {
        let (exchange, seed) = secret.split_at(X25519_LEN);
        let exchange = StaticSecret::from(<[u8; X25519_LEN]>::try_from(exchange).expect("split there"));
        let kem = DecapsulationKey::from_seed(seed.try_into().expect("the rest is a seed"));
        let mut bytes = PublicKey::from(&exchange).as_bytes().to_vec();
        bytes.extend_from_slice(&kem.encapsulation_key().to_bytes());
        let public = PublicKeys::from_bytes(&bytes).expect("made from a secret key");
        Self { secret, exchange, kem, public }
    }

    /// The secret keys as text, for the keyring and for another computer. The
    /// end is a checksum, so a mistake in copying is noticed.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(self.secret.to_vec());
        bytes.extend_from_slice(&Sha256::digest(*self.secret)[..CHECKSUM_LEN]);
        Zeroizing::new(format!("{SECRET_PREFIX}{}", *Zeroizing::new(URL_SAFE_NO_PAD.encode(&*bytes))))
    }

    /// Reads keys written by [`Identity::to_text`].
    pub fn from_text(text: &str) -> Result<Self> {
        let encoded = text.trim().strip_prefix(SECRET_PREFIX);
        let Some(bytes) = encoded.and_then(|encoded| URL_SAFE_NO_PAD.decode(encoded).ok()).map(Zeroizing::new) else {
            bail!("this is not a Hermes key; it starts with {SECRET_PREFIX}");
        };
        let complete = bytes.len() == SECRET_LEN + CHECKSUM_LEN
            && Sha256::digest(&bytes[..SECRET_LEN])[..CHECKSUM_LEN] == bytes[SECRET_LEN..];
        ensure!(complete, "this Hermes key is incomplete or has a mistake in it; copy it again");
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        secret.copy_from_slice(&bytes[..SECRET_LEN]);
        Ok(Self::from_secret(secret))
    }

    pub fn public(&self) -> &PublicKeys {
        &self.public
    }
}

/// What is encrypted: the text, and what else should not be readable on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    /// When it was written by the sender's clock, in seconds since 1970.
    pub sent: i64,
    pub name: Option<String>,
    pub group: Option<String>,
    pub body: String,
}

impl Content {
    fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(self.sent.to_be_bytes().to_vec());
        for field in [&self.name, &self.group] {
            let field = field.as_deref().unwrap_or_default();
            bytes.push(u8::try_from(field.len())?);
            bytes.extend_from_slice(field.as_bytes());
        }
        bytes.extend_from_slice(self.body.as_bytes());
        Ok(bytes)
    }

    #[cfg(test)]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        Self::from_bytes(bytes)
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (sent, mut bytes) = bytes.split_first_chunk()?;
        let sent = i64::from_be_bytes(*sent);
        let mut field = || {
            let (length, rest) = bytes.split_first()?;
            let (field, rest) = rest.split_at_checked(usize::from(*length))?;
            bytes = rest;
            Some(std::str::from_utf8(field).ok()?.to_owned()).map(|field| (!field.is_empty()).then_some(field))
        };
        let (name, group) = (field()?, field()?);
        Some(Self { sent, name, group, body: std::str::from_utf8(bytes).ok()?.to_owned() })
    }
}

/// What a sealed message belongs to: its ID, who sent it and to whom. Changing
/// any of it makes the message impossible to open.
pub struct Context<'a> {
    pub id: &'a str,
    pub from: &'a str,
    pub to: &'a [String],
}

impl Context<'_> {
    /// Every part with its length in front, so no two contexts look the same.
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut add = |part: &str| {
            bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
            bytes.extend_from_slice(part.as_bytes());
        };
        add(self.id);
        add(&base_address(self.from));
        self.to.iter().for_each(|address| add(&base_address(address)));
        bytes
    }
}

/// Why a message could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Not a sealed message, or cut short.
    Malformed,
    /// Sealed for another key than the recipient's.
    OtherRecipient,
    /// Sealed with another key than the one known for the sender.
    OtherSender,
    /// Changed on the way, or not written by the sender.
    Forged,
}

/// Whether `text` is a sealed message.
pub fn is_sealed(text: &str) -> bool {
    text.starts_with(PREFIX)
}

/// Whether `text` is sealed for `recipient`.
pub fn is_for(text: &str, recipient: &PublicKeys) -> bool {
    decode(text).is_ok_and(|bytes| bytes[KEY_ID_LEN..2 * KEY_ID_LEN] == recipient.id())
}

/// Whether `text` names `sender` as the key it was sealed with.
pub fn is_from(text: &str, sender: &PublicKeys) -> bool {
    decode(text).is_ok_and(|bytes| bytes[..KEY_ID_LEN] == sender.id())
}

fn decode(text: &str) -> Result<Vec<u8>, OpenError> {
    let encoded = text.strip_prefix(PREFIX).ok_or(OpenError::Malformed)?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| OpenError::Malformed)?;
    if bytes.len() < HEADER_LEN { Err(OpenError::Malformed) } else { Ok(bytes) }
}

/// The cipher of one message. `None` when an X25519 key was chosen so that the
/// result is the same for every secret.
fn cipher(
    (one_time, own): (&SharedSecret, &SharedSecret),
    kem: &[u8],
    (sender, recipient): (&PublicKeys, &PublicKeys),
    exchange: &[u8],
) -> Option<(ChaCha20Poly1305, Nonce)> {
    if !one_time.was_contributory() || !own.was_contributory() {
        return None;
    }
    let secrets = Zeroizing::new([one_time.as_bytes().as_slice(), own.as_bytes(), kem].concat());
    let mut keys = Zeroizing::new([0; 44]);
    Hkdf::<Sha256>::new(None, &secrets)
        .expand_multi_info(&[LABEL, &sender.bytes, &recipient.bytes, exchange], &mut *keys)
        .expect("a short output");
    let (key, nonce) = keys.split_at(32);
    // Every message has its own key, so its nonce can come from the same place.
    Some((ChaCha20Poly1305::new(&Key::try_from(key).ok()?), Nonce::try_from(nonce).ok()?))
}

/// Encrypts `content` from `sender` so that only `recipient` can read it.
pub fn seal(sender: &Identity, recipient: &PublicKeys, context: &Context<'_>, content: &Content) -> Result<String> {
    let one_time = EphemeralSecret::random();
    let one_time_public = PublicKey::from(&one_time);
    let (kem_ciphertext, kem_secret) = recipient.kem.encapsulate();
    let kem_secret = Zeroizing::new(kem_secret);
    let exchange = [one_time_public.as_bytes().as_slice(), &kem_ciphertext].concat();
    let secrets = (one_time.diffie_hellman(&recipient.exchange), sender.exchange.diffie_hellman(&recipient.exchange));
    let Some((cipher, nonce)) = cipher((&secrets.0, &secrets.1), &kem_secret, (&sender.public, recipient), &exchange)
    else {
        bail!("the recipient's encryption key is not usable");
    };
    let payload = Payload { msg: &content.to_bytes()?, aad: &context.to_bytes() };
    let Ok(encrypted) = cipher.encrypt(&nonce, payload) else { bail!("the message could not be encrypted") };
    let sealed = [&sender.public.id()[..], &recipient.id(), &exchange, &encrypted].concat();
    Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(sealed)))
}

/// Decrypts a message that `sender` sealed for `recipient`.
pub fn open(recipient: &Identity, sender: &PublicKeys, context: &Context<'_>, text: &str) -> Result<Content, OpenError> {
    let sealed = decode(text)?;
    let (header, encrypted) = sealed.split_at(HEADER_LEN);
    if header[KEY_ID_LEN..2 * KEY_ID_LEN] != recipient.public.id() {
        return Err(OpenError::OtherRecipient);
    }
    if header[..KEY_ID_LEN] != sender.id() {
        return Err(OpenError::OtherSender);
    }
    let exchange = &header[2 * KEY_ID_LEN..];
    let (one_time, kem_ciphertext) = exchange.split_at(X25519_LEN);
    let one_time = PublicKey::from(<[u8; X25519_LEN]>::try_from(one_time).expect("split there"));
    let kem_secret = recipient.kem.decapsulate_slice(kem_ciphertext).map_err(|_| OpenError::Malformed)?;
    let kem_secret = Zeroizing::new(kem_secret);
    let secrets = (recipient.exchange.diffie_hellman(&one_time), recipient.exchange.diffie_hellman(&sender.exchange));
    let (cipher, nonce) = cipher((&secrets.0, &secrets.1), &kem_secret, (sender, &recipient.public), exchange)
        .ok_or(OpenError::Forged)?;
    let payload = Payload { msg: encrypted, aad: &context.to_bytes() };
    let content = Zeroizing::new(cipher.decrypt(&nonce, payload).map_err(|_| OpenError::Forged)?);
    Content::from_bytes(&content).ok_or(OpenError::Malformed)
}

/// The number two people compare to check that each has the other's real key:
/// the same on both sides, 60 digits in groups of five. Each half stands for
/// one person's address and key, the lower address first.
pub fn safety_number(one: (&str, &PublicKeys), other: (&str, &PublicKeys)) -> String {
    let mut people = [one, other].map(|(address, keys)| (base_address(address), keys));
    people.sort_by(|a, b| a.0.cmp(&b.0));
    let groups = people.iter().flat_map(|(address, keys)| {
        let mut hash = Sha512::new();
        hash.update(b"hermes safety number v1");
        hash.update((address.len() as u64).to_be_bytes());
        hash.update(address);
        hash.update(&keys.bytes);
        let hash = hash.finalize();
        let groups: Vec<String> = hash
            .chunks(5)
            .take(6)
            .map(|chunk| chunk.iter().fold(0u64, |number, byte| number << 8 | u64::from(*byte)) % 100_000)
            .map(|number| format!("{number:05}"))
            .collect();
        groups
    });
    groups.collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The same identity for the same number, without random numbers.
    pub(crate) fn identity(number: u8) -> Identity {
        Identity::from_secret(Zeroizing::new([number; SECRET_LEN]))
    }

    fn to() -> Vec<String> {
        vec!["peter@example.com".into(), "clark@example.com".into()]
    }

    fn context(to: &[String]) -> Context<'_> {
        Context { id: "-Na", from: "bruce@example.com", to }
    }

    fn content(body: &str) -> Content {
        Content { sent: 5, name: Some("Bruce".into()), group: Some("team".into()), body: body.into() }
    }

    #[test]
    fn a_sealed_message_opens_for_its_recipient_only() {
        let (bruce, peter, clark) = (identity(1), identity(2), identity(3));
        let long = "x".repeat(12_000);
        for body in ["hello", "", "two\nlines \u{1f600} \u{0}", &long] {
            let sealed = seal(&bruce, peter.public(), &context(&to()), &content(body)).unwrap();
            assert!(is_sealed(&sealed) && is_for(&sealed, peter.public()) && is_from(&sealed, bruce.public()));
            assert_eq!(open(&peter, bruce.public(), &context(&to()), &sealed), Ok(content(body)));
            assert_eq!(open(&clark, bruce.public(), &context(&to()), &sealed), Err(OpenError::OtherRecipient));
            assert_eq!(open(&bruce, bruce.public(), &context(&to()), &sealed), Err(OpenError::OtherRecipient));
            assert_eq!(open(&peter, clark.public(), &context(&to()), &sealed), Err(OpenError::OtherSender));
        }
        let bare = Content { sent: -1, name: None, group: None, body: "hi".into() };
        let sealed = seal(&bruce, peter.public(), &context(&to()), &bare).unwrap();
        assert_eq!(open(&peter, bruce.public(), &context(&to()), &sealed), Ok(bare));
    }

    #[test]
    fn nothing_readable_is_left_and_no_two_are_alike() {
        let (bruce, peter) = (identity(1), identity(2));
        let seal = || seal(&bruce, peter.public(), &context(&to()), &content("meet at the old harbour")).unwrap();
        let (one, two) = (seal(), seal());
        let bytes = URL_SAFE_NO_PAD.decode(one.strip_prefix(PREFIX).unwrap()).unwrap();
        for word in ["harbour", "Bruce", "team"] {
            assert!(!bytes.windows(word.len()).any(|part| part == word.as_bytes()), "{word}");
        }
        assert_ne!(one[PREFIX.len() + 30..], two[PREFIX.len() + 30..], "a new key each time");
    }

    #[test]
    fn a_change_anywhere_is_noticed() {
        let (bruce, peter) = (identity(1), identity(2));
        let sealed = seal(&bruce, peter.public(), &context(&to()), &content("hello")).unwrap();
        let bytes = URL_SAFE_NO_PAD.decode(sealed.strip_prefix(PREFIX).unwrap()).unwrap();
        for at in (0..bytes.len()).step_by(7).chain(HEADER_LEN - 3..bytes.len()) {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            let changed = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(changed));
            assert!(open(&peter, bruce.public(), &context(&to()), &changed).is_err(), "byte {at}");
        }
        for length in [0, 1, HEADER_LEN - 1, HEADER_LEN, HEADER_LEN + 15, bytes.len() - 1] {
            let cut = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&bytes[..length]));
            assert!(open(&peter, bruce.public(), &context(&to()), &cut).is_err(), "{length} bytes");
        }
        for text in ["", "hello", PREFIX, "hermes1.***", "hermes2.AAAA", " hermes1.AAAA"] {
            assert_eq!(open(&peter, bruce.public(), &context(&to()), text), Err(OpenError::Malformed), "{text:?}");
        }
    }

    #[test]
    fn a_message_cannot_be_moved_to_another_place() {
        let (bruce, peter) = (identity(1), identity(2));
        let sealed = seal(&bruce, peter.public(), &context(&to()), &content("yes")).unwrap();
        let fewer = vec!["peter@example.com".to_owned()];
        let turned: Vec<String> = to().into_iter().rev().collect();
        let joined = vec!["peter@example.comclark@example.com".to_owned()];
        for moved in [
            Context { id: "-Nb", ..context(&to()) },
            Context { from: "clark@example.com", ..context(&to()) },
            context(&fewer),
            context(&turned),
            context(&joined),
            context(&[]),
        ] {
            assert_eq!(open(&peter, bruce.public(), &moved, &sealed), Err(OpenError::Forged));
        }
        // A plus tag or other case is still the same mailbox.
        let tagged = vec!["Peter+hermes@example.com".to_owned(), "clark+hermes@example.com".to_owned()];
        let same = Context { id: "-Na", from: "Bruce+hermes@Example.com", to: &tagged };
        assert!(open(&peter, bruce.public(), &same, &sealed).is_ok());
    }

    /// Someone who knows only public keys, such as whoever runs the database,
    /// can encrypt to a person but not in somebody else's name.
    #[test]
    fn nobody_can_write_in_the_name_of_another() {
        let (bruce, peter, mallory) = (identity(1), identity(2), identity(9));
        let sealed = seal(&mallory, peter.public(), &context(&to()), &content("send money")).unwrap();
        let mut bytes = URL_SAFE_NO_PAD.decode(sealed.strip_prefix(PREFIX).unwrap()).unwrap();
        bytes[..KEY_ID_LEN].copy_from_slice(&bruce.public().id());
        let claimed = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&bytes));
        assert!(is_from(&claimed, bruce.public()));
        assert_eq!(open(&peter, bruce.public(), &context(&to()), &claimed), Err(OpenError::Forged));

        // Nor by mixing a key of their own with the name of the sender.
        let mut mixed = identity(9);
        mixed.public = bruce.public().clone();
        let sealed = seal(&mixed, peter.public(), &context(&to()), &content("send money")).unwrap();
        assert_eq!(open(&peter, bruce.public(), &context(&to()), &sealed), Err(OpenError::Forged));
    }

    /// Each secret alone must matter: a message must not open when only one of
    /// the recipient's two keys is right.
    #[test]
    fn both_exchanges_are_needed_to_open() {
        let (bruce, peter) = (identity(1), identity(2));
        let sealed = seal(&bruce, peter.public(), &context(&to()), &content("hello")).unwrap();
        let mut no_kem = identity(2);
        no_kem.kem = identity(3).kem;
        assert_eq!(open(&no_kem, bruce.public(), &context(&to()), &sealed), Err(OpenError::Forged));
        let mut no_exchange = identity(2);
        no_exchange.exchange = identity(3).exchange;
        assert_eq!(open(&no_exchange, bruce.public(), &context(&to()), &sealed), Err(OpenError::Forged));
    }

    /// The key agreement done again here, step by step, from the description in
    /// `docs/encryption.md`, so that a change of the format does not pass unseen.
    #[test]
    fn the_format_is_the_documented_one() {
        let (bruce, peter) = (identity(1), identity(2));
        let to = vec!["peter@example.com".to_owned()];
        let sealed = seal(&bruce, peter.public(), &context(&to), &content("hello")).unwrap();
        let bytes = URL_SAFE_NO_PAD.decode(sealed.strip_prefix("hermes1.").unwrap()).unwrap();
        assert_eq!(bytes[..8], Sha256::digest(&bruce.public().bytes)[..8]);
        assert_eq!(bytes[8..16], Sha256::digest(&peter.public().bytes)[..8]);
        let one_time = PublicKey::from(<[u8; 32]>::try_from(&bytes[16..48]).unwrap());
        let secret = StaticSecret::from([2; 32]);
        let kem = DecapsulationKey::from_seed([2u8; 64].into());
        let mut secrets = secret.diffie_hellman(&one_time).as_bytes().to_vec();
        secrets.extend(secret.diffie_hellman(&PublicKey::from(&StaticSecret::from([1; 32]))).as_bytes());
        secrets.extend(kem.decapsulate_slice(&bytes[48..1136]).unwrap());
        assert_eq!(secrets.len(), 96);
        let mut info = b"hermes end-to-end encryption v1".to_vec();
        info.extend(&bruce.public().bytes);
        info.extend(&peter.public().bytes);
        info.extend(&bytes[16..1136]);
        let mut keys = [0; 44];
        Hkdf::<Sha256>::new(None, &secrets).expand(&info, &mut keys).unwrap();
        let mut aad = Vec::new();
        for part in ["-Na", "bruce@example.com", "peter@example.com"] {
            aad.extend((part.len() as u64).to_be_bytes());
            aad.extend(part.as_bytes());
        }
        let cipher = ChaCha20Poly1305::new(&Key::try_from(&keys[..32]).unwrap());
        let payload = Payload { msg: &bytes[1136..], aad: &aad };
        let plain = cipher.decrypt(&Nonce::try_from(&keys[32..]).unwrap(), payload).unwrap();
        assert_eq!(plain, b"\0\0\0\0\0\0\0\x05\x05Bruce\x04teamhello");
    }

    #[test]
    fn keys_chosen_to_give_a_known_secret_are_refused() {
        let (bruce, peter) = (identity(1), identity(2));
        let mut zero = peter.public().bytes.clone();
        zero[..X25519_LEN].fill(0);
        let zero = PublicKeys::from_bytes(&zero).unwrap();
        assert!(seal(&bruce, &zero, &context(&to()), &content("hello")).is_err());

        let sealed = seal(&bruce, peter.public(), &context(&to()), &content("hello")).unwrap();
        let mut bytes = URL_SAFE_NO_PAD.decode(sealed.strip_prefix(PREFIX).unwrap()).unwrap();
        bytes[2 * KEY_ID_LEN..2 * KEY_ID_LEN + X25519_LEN].fill(0);
        let sealed = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&bytes));
        assert_eq!(open(&peter, bruce.public(), &context(&to()), &sealed), Err(OpenError::Forged));
    }

    #[test]
    fn public_keys_survive_as_text() {
        let keys = identity(1).public().clone();
        let text = keys.to_text();
        assert_eq!(text.len(), PUBLIC_TEXT_LEN);
        assert_eq!(PublicKeys::from_text(&text).unwrap(), keys);
        // Coefficients of an ML-KEM key must be below the modulus.
        let out_of_range = URL_SAFE_NO_PAD.encode([0xff; PUBLIC_LEN]);
        for bad in ["", "null", &text[1..], &format!("{text}AA"), &format!("{text}="), &out_of_range] {
            assert!(PublicKeys::from_text(bad).is_err(), "{bad:.20}");
        }
    }

    #[test]
    fn secret_keys_survive_as_text_and_mistakes_are_noticed() {
        let identity = Identity::generate().unwrap();
        let text = identity.to_text();
        assert_eq!(Identity::from_text(&format!(" {} \n", *text)).unwrap().public(), identity.public());
        assert_ne!(Identity::generate().unwrap().public(), identity.public());
        let mut mistyped = text.to_string().into_bytes();
        mistyped[20] = if mistyped[20] == b'A' { b'B' } else { b'A' };
        for bad in ["", "hello", &text[..text.len() - 4], std::str::from_utf8(&mistyped).unwrap(), &text[12..]] {
            assert!(Identity::from_text(bad).is_err());
        }
    }

    #[test]
    fn both_people_see_the_same_safety_number() {
        let (bruce, peter, mallory) = (identity(1), identity(2), identity(9));
        let number = safety_number(("bruce@example.com", bruce.public()), ("peter@example.com", peter.public()));
        assert_eq!(number, safety_number(("Peter+hermes@example.com", peter.public()), ("bruce@example.com", bruce.public())));
        let groups: Vec<&str> = number.split(' ').collect();
        assert_eq!(groups.len(), 12);
        assert!(groups.iter().all(|group| group.len() == 5 && group.bytes().all(|digit| digit.is_ascii_digit())), "{number}");
        for other in [
            safety_number(("bruce@example.com", mallory.public()), ("peter@example.com", peter.public())),
            safety_number(("bruce@example.com", bruce.public()), ("peter@example.com", mallory.public())),
            safety_number(("bruce@example.com", bruce.public()), ("clark@example.com", peter.public())),
        ] {
            assert_ne!(number, other);
        }
    }

    #[test]
    fn names_too_long_for_the_format_are_an_error_and_damaged_content_is_none() {
        let long = Content { sent: 0, name: Some("n".repeat(256)), group: None, body: String::new() };
        assert!(long.to_bytes().is_err());
        for bytes in [&b""[..], b"\x01", b"\x05abc", b"\x00", b"\x01\xff\x00hi", b"\x00\x00\xff"] {
            assert_eq!(Content::from_bytes(bytes), None, "{bytes:?}");
            assert_eq!(Content::from_bytes(&[&[0; 8], bytes].concat()), None, "{bytes:?} after a time");
        }
    }
}
