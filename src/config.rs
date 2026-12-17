//! Fixed connection settings, address helpers and the saved default account.
//!
//! Hermes currently supports Gmail only. Both Gmail servers use implicit TLS
//! from the first byte, as documented in Google's IMAP/SMTP setup guide.
//!
//! The only setting stored on disk is the default account address, in
//! `hermes/config.toml` under the user's configuration folder. The app
//! password is never written there; it lives in the OS keyring.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Gmail IMAP server (implicit TLS).
pub const IMAP_HOST: &str = "imap.gmail.com";
/// Gmail IMAP port for implicit TLS.
pub const IMAP_PORT: u16 = 993;
/// Gmail SMTP submission server (implicit TLS).
pub const SMTP_HOST: &str = "smtp.gmail.com";
/// Gmail SMTP submission port for implicit TLS.
pub const SMTP_PORT: u16 = 465;

/// IMAP folder that the user's Gmail filter files chat mail into.
pub const HERMES_FOLDER: &str = "Hermes";
/// Folder used when the Hermes label does not exist yet.
pub const FALLBACK_FOLDER: &str = "INBOX";

/// Service name under which the app password is stored in the OS keyring.
pub const KEYRING_SERVICE: &str = "hermes";

/// Plus-address tag that routes chat mail to the Hermes label.
pub const PLUS_TAG: &str = "hermes";

/// Checks that `address` looks like a single mailbox address.
///
/// This is a deliberately small sanity check, not a full RFC 5322 parser:
/// the mail server remains the final authority on what it accepts.
pub fn validate_address(address: &str) -> Result<()> {
    if address.is_empty()
        || address.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\\' | '<' | '>' | ','))
    {
        bail!("{address:?} is not a valid email address");
    }
    let Some((local, domain)) = address.split_once('@') else {
        bail!("{address:?} is not a valid email address; use the full address, for example friend@example.com");
    };
    let domain_ok = !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.');
    if local.is_empty() || !domain_ok {
        bail!("{address:?} is not a valid email address");
    }
    Ok(())
}

/// Returns the `name+hermes@domain` form of `address`.
///
/// Addresses that already carry a plus tag are returned unchanged, so a
/// user can still type an explicit plus address.
pub fn plus_address(address: &str) -> Result<String> {
    validate_address(address)?;
    let (local, domain) = address.split_once('@').expect("validated above");
    if local.contains('+') {
        return Ok(address.to_owned());
    }
    Ok(format!("{local}+{PLUS_TAG}@{domain}"))
}

/// Name of the settings file inside the Hermes configuration folder.
const CONFIG_FILE: &str = "config.toml";

/// Returns the path of the settings file, if the user's configuration folder is known.
///
/// Windows uses `%APPDATA%\hermes\config.toml`; other systems use
/// `$XDG_CONFIG_HOME/hermes/config.toml`, falling back to `~/.config`.
pub fn config_path() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
    };
    base.map(|dir| dir.join("hermes").join(CONFIG_FILE))
}

/// Reads the saved default account from `path`; a missing file means none is saved.
pub fn read_saved_account(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(contents) => Ok(parse_account(&contents)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("could not read {}", path.display())),
    }
}

/// Saves `account` as the default account in `path`, creating its folder if needed.
pub fn write_saved_account(path: &Path, account: &str) -> Result<()> {
    validate_address(account)?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("could not create {}", dir.display()))?;
    }
    let contents = format!(
        "# Hermes settings. The app password is kept in the system keyring, not in this file.\naccount = \"{account}\"\n"
    );
    fs::write(path, contents).with_context(|| format!("could not write {}", path.display()))
}

/// Clears the saved default account if it is `address`, compared without regard to case.
///
/// The settings file holds only the default account, so clearing it deletes
/// the file. Returns `true` if the default was cleared and `false` if no
/// default is saved or it is a different address.
pub fn clear_saved_account_if(path: &Path, address: &str) -> Result<bool> {
    match read_saved_account(path)? {
        Some(saved) if saved.eq_ignore_ascii_case(address.trim()) => {
            fs::remove_file(path).with_context(|| format!("could not remove {}", path.display()))?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Extracts the `account = "..."` value from the settings file contents.
fn parse_account(contents: &str) -> Option<String> {
    contents.lines().find_map(|line| {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }
        let (key, value) = line.split_once('=')?;
        if key.trim() != "account" {
            return None;
        }
        let value = value.trim().trim_matches('"').trim();
        (!value.is_empty()).then(|| value.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns a fresh, empty temporary folder unique to this test run.
    fn temp_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hermes-test-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn saved_account_round_trip() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("hermes").join(CONFIG_FILE);
        write_saved_account(&path, "alice@example.com").unwrap();
        assert_eq!(read_saved_account(&path).unwrap().as_deref(), Some("alice@example.com"));
        let contents = fs::read_to_string(&path).unwrap();
        assert!(!contents.to_lowercase().contains("password ="), "config must not hold a password");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_config_means_no_saved_account() {
        let dir = temp_dir("missing");
        assert_eq!(read_saved_account(&dir.join(CONFIG_FILE)).unwrap(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_account_is_not_saved() {
        let dir = temp_dir("invalid");
        let path = dir.join(CONFIG_FILE);
        assert!(write_saved_account(&path, "bob").is_err());
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parses_account_line() {
        assert_eq!(parse_account("account = \"alice@example.com\"\n").as_deref(), Some("alice@example.com"));
        assert_eq!(parse_account("# note\n  account=alice@example.com  \n").as_deref(), Some("alice@example.com"));
        assert_eq!(parse_account("# account = \"x@example.com\"\n"), None);
        assert_eq!(parse_account("other = 1\n"), None);
        assert_eq!(parse_account("account = \"\"\n"), None);
    }

    #[test]
    fn clearing_matching_default_removes_it() {
        let dir = temp_dir("clear-match");
        let path = dir.join(CONFIG_FILE);
        write_saved_account(&path, "alice@example.com").unwrap();
        assert!(clear_saved_account_if(&path, "Alice@Example.com").unwrap());
        assert_eq!(read_saved_account(&path).unwrap(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clearing_other_address_keeps_default() {
        let dir = temp_dir("clear-other");
        let path = dir.join(CONFIG_FILE);
        write_saved_account(&path, "alice@example.com").unwrap();
        assert!(!clear_saved_account_if(&path, "bob@example.com").unwrap());
        assert_eq!(read_saved_account(&path).unwrap().as_deref(), Some("alice@example.com"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clearing_without_config_does_nothing() {
        let dir = temp_dir("clear-missing");
        assert!(!clear_saved_account_if(&dir.join(CONFIG_FILE), "alice@example.com").unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bare_name_asks_for_full_address() {
        let error = validate_address("bob").unwrap_err().to_string();
        assert!(error.contains("full address"), "unexpected error: {error}");
    }

    #[test]
    fn accepts_plain_address() {
        assert!(validate_address("alice@example.com").is_ok());
    }

    #[test]
    fn rejects_malformed_addresses() {
        for bad in [
            "",
            "alice",
            "@example.com",
            "alice@",
            "a@b@c.com",
            "alice @example.com",
            "alice@example",
            "\"alice\"@example.com",
            "alice@example.com,bob@example.com",
        ] {
            assert!(validate_address(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn adds_plus_tag() {
        assert_eq!(plus_address("alice@example.com").unwrap(), "alice+hermes@example.com");
    }

    #[test]
    fn keeps_existing_plus_tag() {
        assert_eq!(plus_address("alice+hermes@example.com").unwrap(), "alice+hermes@example.com");
        assert_eq!(plus_address("alice+other@example.com").unwrap(), "alice+other@example.com");
    }

    #[test]
    fn plus_address_rejects_invalid_input() {
        assert!(plus_address("not-an-address").is_err());
    }
}
