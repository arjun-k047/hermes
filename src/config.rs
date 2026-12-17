//! Fixed connection settings and address helpers.
//!
//! Phase 1 targets Gmail only. Both servers use implicit TLS from the first
//! byte, as documented in Google's IMAP/SMTP setup guide.

use anyhow::{Result, bail};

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
    if address.is_empty() || address.chars().any(char::is_whitespace) {
        bail!("{address:?} is not a valid email address");
    }
    let Some((local, domain)) = address.split_once('@') else {
        bail!("{address:?} is not a valid email address (missing @)");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_address() {
        assert!(validate_address("alice@example.com").is_ok());
    }

    #[test]
    fn rejects_malformed_addresses() {
        for bad in ["", "alice", "@example.com", "alice@", "a@b@c.com", "alice @example.com", "alice@example"] {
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
