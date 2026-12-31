//! Secret storage in the operating system keyring: the Gmail app password,
//! the Firebase refresh token, the encryption key (see [`crate::keys`]) and the
//! key of the message history (see [`crate::history_key`]), each under its own
//! service name.
//!
//! They live only in the keyring (Windows Credential Manager or the Secret
//! Service on Linux) and are never written to a file. Only the two keys are ever
//! printed, by `hermes key export`. The Firebase password itself is not stored
//! at all: signing in once gives a refresh token, which is what Hermes keeps.

use anyhow::{Result, bail};
use keyring::Entry;

use crate::config::{FIREBASE_KEYRING_SERVICE, HISTORY_KEYRING_SERVICE, KEYRING_SERVICE, KEYS_KEYRING_SERVICE};

/// Removes the spaces Google shows inside a 16-character app password.
pub fn normalize_app_password(input: &str) -> String {
    input.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Returns the keyring entry that holds the app password for `account`.
pub fn entry_for(account: &str) -> Result<Entry> {
    Ok(Entry::new(KEYRING_SERVICE, account)?)
}

/// Stores `password` in `entry` after normalising it.
pub fn store(entry: &Entry, password: &str) -> Result<()> {
    let password = normalize_app_password(password);
    if password.is_empty() {
        bail!("the app password is empty");
    }
    entry.set_password(&password)?;
    Ok(())
}

/// Returns the keyring entry that holds the Firebase refresh token for `account`.
pub fn firebase_entry_for(account: &str) -> Result<Entry> {
    Ok(Entry::new(FIREBASE_KEYRING_SERVICE, account)?)
}

/// Returns the keyring entry that holds the encryption key of `account`.
pub fn identity_entry_for(account: &str) -> Result<Entry> {
    Ok(Entry::new(KEYS_KEYRING_SERVICE, account)?)
}

/// Returns the keyring entry that holds the key of the message history, which
/// all accounts on this computer share.
pub fn history_entry() -> Result<Entry> {
    Ok(Entry::new(HISTORY_KEYRING_SERVICE, "history")?)
}

/// Stores a Firebase refresh token in `entry`.
pub fn store_token(entry: &Entry, token: &str) -> Result<()> {
    if token.trim().is_empty() {
        bail!("Firebase returned an empty refresh token");
    }
    entry.set_password(token.trim())?;
    Ok(())
}

/// Loads the secret held in `entry` (an app password, a token or a key),
/// or `None` if none is saved.
pub fn load_optional(entry: &Entry) -> Result<Option<String>> {
    match entry.get_password() {
        Ok(token) => Ok(Some(token)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Deletes the app password held in `entry`.
///
/// Returns `true` if a password was deleted and `false` if none was saved,
/// so callers can report either case without treating it as an error.
pub fn remove(entry: &Entry) -> Result<bool> {
    match entry.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyring::{mock, set_default_credential_builder};

    fn mock_entry(account: &str) -> Entry {
        set_default_credential_builder(mock::default_credential_builder());
        entry_for(account).expect("mock entry")
    }

    #[test]
    fn strips_spaces_from_app_password() {
        assert_eq!(normalize_app_password("abcd efgh ijkl mnop"), "abcdefghijklmnop");
        assert_eq!(normalize_app_password("  abcdefghijklmnop \n"), "abcdefghijklmnop");
    }

    #[test]
    fn stored_password_can_be_read_back() {
        let entry = mock_entry("alice@example.com");
        store(&entry, "abcd efgh ijkl mnop").unwrap();
        assert_eq!(load_optional(&entry).unwrap().as_deref(), Some("abcdefghijklmnop"));
    }

    #[test]
    fn missing_password_reads_as_none() {
        let entry = mock_entry("nobody@example.com");
        assert_eq!(load_optional(&entry).unwrap(), None);
    }

    #[test]
    fn remove_deletes_a_saved_password() {
        let entry = mock_entry("alice@example.com");
        store(&entry, "abcdefghijklmnop").unwrap();
        assert!(remove(&entry).unwrap());
        assert_eq!(load_optional(&entry).unwrap(), None);
    }

    #[test]
    fn remove_reports_when_nothing_was_saved() {
        let entry = mock_entry("nobody@example.com");
        assert!(!remove(&entry).unwrap());
    }

    #[test]
    fn firebase_tokens_are_kept_apart_from_app_passwords() {
        set_default_credential_builder(mock::default_credential_builder());
        let token_entry = firebase_entry_for("alice@example.com").unwrap();
        assert_eq!(load_optional(&token_entry).unwrap(), None);
        store_token(&token_entry, " refresh-token ").unwrap();
        assert_eq!(load_optional(&token_entry).unwrap().as_deref(), Some("refresh-token"));
        assert!(store_token(&token_entry, "  ").is_err());
    }

    #[test]
    fn empty_password_is_rejected() {
        let entry = mock_entry("alice@example.com");
        assert!(store(&entry, "   ").is_err());
    }

    #[test]
    fn a_locked_keyring_is_an_error_not_a_missing_password() {
        for action in ["load", "store", "remove"] {
            let entry = mock_entry("alice@example.com");
            let mock: &mock::MockCredential = entry.get_credential().downcast_ref().expect("mock credential");
            mock.set_error(keyring::Error::NoStorageAccess("locked".into()));
            let failed = match action {
                "load" => load_optional(&entry).is_err(),
                "store" => store(&entry, "abcdefghijklmnop").is_err(),
                _ => remove(&entry).is_err(),
            };
            assert!(failed, "{action} should report a locked keyring");
        }
    }

    #[test]
    fn a_secret_that_is_not_text_is_an_error() {
        let entry = mock_entry("alice@example.com");
        entry.set_secret(&[0xff, 0xfe]).unwrap();
        assert!(load_optional(&entry).is_err());
    }
}
