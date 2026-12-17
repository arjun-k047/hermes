//! App-password storage in the operating system keyring.
//!
//! The password lives only in the keyring (Windows Credential Manager or the
//! Secret Service on Linux). It is never written to a file or printed.

use anyhow::{Result, bail};
use keyring::Entry;

use crate::config::KEYRING_SERVICE;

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

/// Loads the app password from `entry`, with a clear message when none is saved.
pub fn load(entry: &Entry, account: &str) -> Result<String> {
    match entry.get_password() {
        Ok(password) => Ok(password),
        Err(keyring::Error::NoEntry) => {
            bail!("no app password saved for {account}; run `hermes setup {account}` first")
        }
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
        assert_eq!(load(&entry, "alice@example.com").unwrap(), "abcdefghijklmnop");
    }

    #[test]
    fn missing_password_gives_setup_hint() {
        let entry = mock_entry("nobody@example.com");
        let error = load(&entry, "nobody@example.com").unwrap_err().to_string();
        assert!(error.contains("hermes setup"), "unexpected error: {error}");
    }

    #[test]
    fn remove_deletes_a_saved_password() {
        let entry = mock_entry("alice@example.com");
        store(&entry, "abcdefghijklmnop").unwrap();
        assert!(remove(&entry).unwrap());
        assert!(load(&entry, "alice@example.com").is_err());
    }

    #[test]
    fn remove_reports_when_nothing_was_saved() {
        let entry = mock_entry("nobody@example.com");
        assert!(!remove(&entry).unwrap());
    }

    #[test]
    fn empty_password_is_rejected() {
        let entry = mock_entry("alice@example.com");
        assert!(store(&entry, "   ").is_err());
    }
}
