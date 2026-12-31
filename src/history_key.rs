//! Encryption of the messages in the history file on this computer.
//!
//! One random 256-bit key, kept in the system keyring, encrypts every message
//! with XChaCha20-Poly1305. The best known quantum attack on such a key is
//! Grover's search, which leaves about 128 bits of strength. There is no key
//! exchange here for a quantum computer to break, so ML-KEM, which protects
//! messages on their way (see [`crate::seal`]), has nothing to add.
//!
//! The design is explained in `docs/encryption.md`.

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use keyring::Entry;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::secrets;

/// Starts a history key written as text.
const PREFIX: &str = "hermes-history1.";
/// Sets the ID of a key apart from any other hash of it.
const ID_LABEL: &[u8] = b"hermes history key id v1";
/// Sets the encryption of this format apart from any other use of the key.
const LABEL: &[u8] = b"hermes history v1";

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const CHECKSUM_LEN: usize = 4;

/// Names a key without giving it away, so that a missing or wrong key is told
/// apart from a damaged message.
pub type KeyId = [u8; 8];

/// Where a message stands in the history. A message moved to another account,
/// sender or ID does not open.
pub struct Place<'a> {
    pub account: &'a str,
    pub sender: &'a str,
    pub id: &'a str,
}

impl Place<'_> {
    /// Every part with its length in front, so no two places look the same.
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = LABEL.to_vec();
        for part in [self.account, self.sender, self.id] {
            bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
            bytes.extend_from_slice(part.as_bytes());
        }
        bytes
    }
}

/// The key of the history.
pub struct HistoryKey {
    secret: Zeroizing<[u8; KEY_LEN]>,
}

impl HistoryKey {
    /// Makes a new key from the system's random numbers.
    pub fn generate() -> Result<Self> {
        let mut secret = Zeroizing::new([0; KEY_LEN]);
        random(&mut *secret)?;
        Ok(Self { secret })
    }

    /// The key saved in `entry`, if there is one.
    pub fn load(entry: &Entry) -> Result<Option<Self>> {
        let saved = secrets::load_optional(entry).context("could not read the history key from the system keyring")?;
        let key = saved.map(Zeroizing::new).map(|text| Self::from_text(&text)).transpose();
        key.context("the history key in the system keyring is damaged")
    }

    /// Saves the key in `entry` and reads it back: what is encrypted with a key
    /// that was not really saved would be lost.
    pub fn save(&self, entry: &Entry) -> Result<()> {
        entry.set_password(&self.to_text()).context("could not save the history key in the system keyring")?;
        let saved = Self::load(entry)?;
        ensure!(saved.is_some_and(|saved| *saved.secret == *self.secret), "the system keyring did not keep the history key");
        Ok(())
    }

    /// The key saved in `entry`, made and saved now if there is none.
    pub fn ensure(entry: &Entry) -> Result<Self> {
        if let Some(key) = Self::load(entry)? {
            return Ok(key);
        }
        let key = Self::generate()?;
        key.save(entry)?;
        Ok(key)
    }

    /// The key as text, for the keyring and for a backup. The end is a
    /// checksum, so a mistake in copying is noticed.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(self.secret.to_vec());
        bytes.extend_from_slice(&Sha256::digest(*self.secret)[..CHECKSUM_LEN]);
        Zeroizing::new(format!("{PREFIX}{}", *Zeroizing::new(URL_SAFE_NO_PAD.encode(&*bytes))))
    }

    /// Reads a key written by [`HistoryKey::to_text`].
    pub fn from_text(text: &str) -> Result<Self> {
        let encoded = text.trim().strip_prefix(PREFIX);
        let Some(bytes) = encoded.and_then(|encoded| URL_SAFE_NO_PAD.decode(encoded).ok()).map(Zeroizing::new) else {
            bail!("this is not a Hermes history key; it starts with {PREFIX}");
        };
        let complete = bytes.len() == KEY_LEN + CHECKSUM_LEN
            && Sha256::digest(&bytes[..KEY_LEN])[..CHECKSUM_LEN] == bytes[KEY_LEN..];
        ensure!(complete, "this history key is incomplete or has a mistake in it; copy it again");
        let mut secret = Zeroizing::new([0; KEY_LEN]);
        secret.copy_from_slice(&bytes[..KEY_LEN]);
        Ok(Self { secret })
    }

    pub fn id(&self) -> KeyId {
        let hash = Sha256::new().chain_update(ID_LABEL).chain_update(*self.secret).finalize();
        hash[..size_of::<KeyId>()].try_into().expect("a hash is longer")
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(*self.secret))
    }

    /// Encrypts `text`, which stands at `place`. The result starts with its
    /// random nonce, long enough never to come up twice.
    pub fn seal(&self, place: &Place<'_>, text: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0; NONCE_LEN];
        random(&mut nonce)?;
        let payload = Payload { msg: text, aad: &place.to_bytes() };
        let Ok(encrypted) = self.cipher().encrypt(&XNonce::from(nonce), payload) else {
            bail!("a message could not be encrypted for the history");
        };
        Ok([&nonce[..], &encrypted].concat())
    }

    /// Decrypts what [`HistoryKey::seal`] made for `place`. `None` when it was
    /// changed, moved or made with another key.
    pub fn open(&self, place: &Place<'_>, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (nonce, encrypted) = sealed.split_first_chunk::<NONCE_LEN>()?;
        let payload = Payload { msg: encrypted, aad: &place.to_bytes() };
        self.cipher().decrypt(&XNonce::from(*nonce), payload).ok().map(Zeroizing::new)
    }
}

fn random(bytes: &mut [u8]) -> Result<()> {
    if let Err(error) = getrandom::fill(bytes) {
        bail!("the system gave no random numbers: {error}");
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const PLACE: Place<'_> = Place { account: "bruce@example.com", sender: "peter", id: "-Na" };

    /// A keyring entry of its own, empty and only in memory.
    pub fn empty_entry() -> Entry {
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        secrets::history_entry().unwrap()
    }

    #[test]
    fn what_was_sealed_opens_with_the_same_key_only() {
        let key = HistoryKey::generate().unwrap();
        let sealed = key.seal(&PLACE, b"hello").unwrap();
        assert_eq!(key.open(&PLACE, &sealed).unwrap().as_slice(), b"hello");
        assert!(HistoryKey::generate().unwrap().open(&PLACE, &sealed).is_none());
    }

    #[test]
    fn a_changed_message_does_not_open() {
        let key = HistoryKey::generate().unwrap();
        let sealed = key.seal(&PLACE, b"hello").unwrap();
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(key.open(&PLACE, &changed).is_none(), "byte {at}");
            assert!(key.open(&PLACE, &sealed[..at]).is_none(), "cut at {at}");
        }
    }

    #[test]
    fn a_message_opens_only_in_its_place() {
        let key = HistoryKey::generate().unwrap();
        let sealed = key.seal(&PLACE, b"hello").unwrap();
        for moved in [
            Place { account: "clark@example.com", ..PLACE },
            Place { sender: "clark", ..PLACE },
            Place { id: "-Nb", ..PLACE },
            Place { sender: "peter-", id: "Na", ..PLACE },
        ] {
            assert!(key.open(&moved, &sealed).is_none());
        }
    }

    #[test]
    fn the_same_text_never_looks_the_same() {
        let key = HistoryKey::generate().unwrap();
        assert_ne!(key.seal(&PLACE, b"hello").unwrap(), key.seal(&PLACE, b"hello").unwrap());
    }

    #[test]
    fn the_format_is_the_documented_one() {
        let key = HistoryKey { secret: Zeroizing::new([7; 32]) };
        let sealed = key.seal(&PLACE, b"hello").unwrap();
        let mut context = b"hermes history v1".to_vec();
        for part in ["bruce@example.com", "peter", "-Na"] {
            context.extend_from_slice(&(part.len() as u64).to_be_bytes());
            context.extend_from_slice(part.as_bytes());
        }
        let nonce = XNonce::from(<[u8; 24]>::try_from(&sealed[..24]).unwrap());
        let payload = Payload { msg: &sealed[24..], aad: &context };
        assert_eq!(XChaCha20Poly1305::new(&Key::from([7; 32])).decrypt(&nonce, payload).unwrap(), b"hello");
        assert_eq!(key.id(), Sha256::digest([&b"hermes history key id v1"[..], &[7; 32]].concat())[..8]);
    }

    #[test]
    fn a_key_survives_as_text_and_mistakes_are_noticed() {
        let key = HistoryKey::generate().unwrap();
        let text = key.to_text();
        assert_eq!(HistoryKey::from_text(&format!(" {}\n", *text)).unwrap().id(), key.id());
        let other = if text.as_bytes()[20] == b'A' { "B" } else { "A" };
        let wrong = format!("{}{other}{}", &text[..20], &text[21..]);
        for bad in ["", "hermes-history1.", "hermes-key1.AAAA", &text[..text.len() - 1], &wrong] {
            assert!(HistoryKey::from_text(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_key_is_made_once_and_kept() {
        let entry = empty_entry();
        assert!(HistoryKey::load(&entry).unwrap().is_none());
        let made = HistoryKey::ensure(&entry).unwrap();
        assert_eq!(HistoryKey::ensure(&entry).unwrap().id(), made.id());
    }

    /// Uses the keyring of this computer, under a name of its own that is
    /// removed again. Run it alone: the other tests replace the keyring.
    #[test]
    #[ignore = "writes to the system keyring"]
    fn the_system_keyring_keeps_a_key() {
        let entry = || Entry::new("hermes-history-test", "history").unwrap();
        assert!(HistoryKey::load(&entry()).unwrap().is_none());
        let made = HistoryKey::ensure(&entry()).unwrap();
        let again = HistoryKey::ensure(&entry()).unwrap();
        let removed = secrets::remove(&entry()).unwrap();
        assert!(made.id() == again.id() && removed);
        assert!(HistoryKey::load(&entry()).unwrap().is_none());
    }

    #[test]
    fn a_damaged_key_is_an_error_and_is_not_replaced() {
        let entry = empty_entry();
        entry.set_password("hermes-history1.damaged").unwrap();
        assert!(HistoryKey::ensure(&entry).is_err());
        assert_eq!(entry.get_password().unwrap(), "hermes-history1.damaged");
    }
}
