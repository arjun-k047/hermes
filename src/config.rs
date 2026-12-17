//! Fixed connection settings, address helpers and the user's settings file.
//!
//! Hermes currently supports Gmail only. Both Gmail servers use implicit TLS
//! from the first byte, as documented in Google's IMAP/SMTP setup guide.
//!
//! User settings live in `hermes/config.toml` under the user's configuration
//! folder: the default account, the user's own nickname, friends, groups and
//! the addresses whose chat requests are ignored, and the `[firebase]`
//! section for the Firebase backend.
//! The app password is never written there; it lives in the OS keyring.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Gmail IMAP server (implicit TLS).
pub const IMAP_HOST: &str = "imap.gmail.com";
/// Gmail IMAP port for implicit TLS.
pub const IMAP_PORT: u16 = 993;
/// Gmail SMTP submission server (implicit TLS).
pub const SMTP_HOST: &str = "smtp.gmail.com";
/// Gmail SMTP submission port for implicit TLS.
pub const SMTP_PORT: u16 = 465;

/// Gmail label that the user's mail filter files chat mail into.
///
/// Hermes reads the folder marked `\All` (Gmail's All Mail) when the server
/// lists one; this label is the first fallback when it does not.
pub const HERMES_FOLDER: &str = "Hermes";
/// Last folder tried, when neither All Mail nor the Hermes label can be opened.
pub const FALLBACK_FOLDER: &str = "INBOX";

/// Service name under which the app password is stored in the OS keyring.
pub const KEYRING_SERVICE: &str = "hermes";
/// Service name under which the Firebase refresh token is stored in the OS keyring.
pub const FIREBASE_KEYRING_SERVICE: &str = "hermes-firebase";

/// Plus-address tag that routes chat mail to the Hermes label.
pub const PLUS_TAG: &str = "hermes";

/// Name of the settings file inside the Hermes configuration folder.
const CONFIG_FILE: &str = "config.toml";

/// First line written to the settings file.
const CONFIG_HEADER: &str =
    "# Hermes settings. The app password is kept in the system keyring, not in this file.\n";

/// Everything Hermes stores in `config.toml`.
///
/// Friend and group names are stored in lower case; see [`crate::contacts`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Default account used when `--account` and `HERMES_ACCOUNT` are not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The default account's nickname, sent as the display name of its messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Nicknames of other accounts used on this computer, by address without
    /// a plus tag, in lower case.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub names: BTreeMap<String, String>,
    /// Friend nickname to address.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub friends: BTreeMap<String, String>,
    /// Group name to the friend nicknames it contains.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, Vec<String>>,
    /// Addresses whose chat requests are hidden (`hermes ignore`), without
    /// plus tags and in lower case.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ignored: BTreeSet<String>,
    /// Firebase project values set by hand; see [`FirebaseSettings`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firebase: Option<FirebaseSettings>,
    /// The account this run of Hermes uses, when known. Not saved: it comes
    /// from `--account`, `HERMES_ACCOUNT` or the default each time.
    #[serde(skip)]
    pub active_account: Option<String>,
}

/// The `[firebase]` section of the settings file.
///
/// The project values override the ones built into the binary (see
/// [`crate::firebase::resolve_config`]); neither is secret. Whether an
/// account is signed in is decided by its refresh token in the keyring, and
/// its user ID is read from that sign-in, so nothing per account is kept here.
/// (Earlier test builds wrote a `uid` here; it is ignored.)
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirebaseSettings {
    /// Web API key of the Firebase project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Realtime Database URL of the Firebase project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_url: Option<String>,
}

impl Settings {
    /// The nickname of the account in use: its own entry in `names`, or the
    /// default nickname when it is the default account (or no default is set).
    pub fn own_name(&self) -> Option<&str> {
        let account = self.active_account.as_deref().or(self.account.as_deref());
        if let Some(name) = account.and_then(|account| self.names.get(&base_address(account))) {
            return Some(name);
        }
        let is_default = match (account, self.account.as_deref()) {
            (Some(account), Some(default)) => base_address(account) == base_address(default),
            _ => true,
        };
        if is_default { self.name.as_deref() } else { None }
    }

    /// Reports whether `account` is the default account.
    pub fn is_default(&self, account: &str) -> bool {
        self.account.as_deref().is_some_and(|default| base_address(default) == base_address(account))
    }

    /// Makes `account` the default. The previous default keeps its nickname,
    /// moved into `names`, and `account`'s own nickname becomes the default one.
    pub fn make_default(&mut self, account: &str) {
        if let Some(previous) = self.account.clone()
            && !self.is_default(account)
        {
            if let Some(name) = self.name.take() {
                self.names.insert(base_address(&previous), name);
            }
            self.name = self.names.remove(&base_address(account));
        }
        self.account = Some(account.to_owned());
    }

    /// Forgets `account`'s nickname. If it was the default account and
    /// exactly one other account is known here (in `names`), that one
    /// becomes the default and is returned; otherwise there is no default.
    pub fn forget_account(&mut self, account: &str) -> Option<String> {
        self.names.remove(&base_address(account));
        if !self.is_default(account) {
            return None;
        }
        self.account = None;
        self.name = None;
        if self.names.len() != 1 {
            return None;
        }
        let (other, name) = self.names.pop_first().expect("one entry");
        self.account = Some(other.clone());
        self.name = Some(name);
        Some(other)
    }

    /// Records `name` as the nickname of `account`: the default nickname
    /// when it is the default account, otherwise its own entry.
    pub fn set_own_name(&mut self, account: &str, name: String) {
        let is_default = self.account.as_deref().is_none_or(|default| base_address(default) == base_address(account));
        if is_default {
            self.name = Some(name);
        } else {
            self.names.insert(base_address(account), name);
        }
    }
}

impl Settings {
    /// Parses settings from TOML text.
    pub fn parse(contents: &str) -> Result<Settings> {
        Ok(toml::from_str(contents)?)
    }

    /// Serialises the settings as TOML, starting with an explanatory comment.
    pub fn to_toml(&self) -> Result<String> {
        Ok(format!("{CONFIG_HEADER}{}", toml::to_string(self)?))
    }

    /// Reads settings from `path`; a missing file yields empty settings.
    pub fn load(path: &Path) -> Result<Settings> {
        match fs::read_to_string(path) {
            Ok(contents) => Settings::parse(&contents)
                .with_context(|| format!("{} is not a valid Hermes settings file", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(error) => Err(error).with_context(|| format!("could not read {}", path.display())),
        }
    }

    /// Writes the settings to `path`, creating its folder if needed.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("could not create {}", dir.display()))?;
        }
        fs::write(path, self.to_toml()?).with_context(|| format!("could not write {}", path.display()))
    }
}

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

/// Returns `address` with any `+tag` removed from its local part, in lower case.
///
/// Used to recognise the same mailbox whether or not a plus tag was used.
pub fn base_address(address: &str) -> String {
    let address = address.trim().to_lowercase();
    match address.split_once('@') {
        Some((local, domain)) => {
            let local = local.split_once('+').map_or(local, |(base, _)| base);
            format!("{local}@{domain}")
        }
        None => address,
    }
}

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

    fn sample_settings() -> Settings {
        let mut settings = Settings {
            account: Some("alice@example.com".into()),
            name: Some("Alice".into()),
            ..Settings::default()
        };
        settings.friends.insert("bob".into(), "bob@example.com".into());
        settings.friends.insert("carol".into(), "carol@example.com".into());
        settings.groups.insert("team".into(), vec!["bob".into(), "carol".into()]);
        settings.ignored.insert("mallory@example.com".into());
        settings.names.insert("alice.work@example.com".into(), "Alice at work".into());
        settings.firebase = Some(FirebaseSettings { database_url: Some("https://x.firebaseio.com".into()), ..FirebaseSettings::default() });
        settings
    }

    #[test]
    fn each_account_has_its_own_nickname() {
        let mut settings = sample_settings();
        assert_eq!(settings.own_name(), Some("Alice"), "default account");
        settings.active_account = Some("Alice.Work+hermes@Example.com".into());
        assert_eq!(settings.own_name(), Some("Alice at work"));
        settings.active_account = Some("other@example.com".into());
        assert_eq!(settings.own_name(), None, "the default nickname is not lent to other accounts");

        settings.set_own_name("other@example.com", "Other".into());
        assert_eq!(settings.own_name(), Some("Other"));
        settings.set_own_name("alice@example.com", "Alice L".into());
        assert_eq!(settings.name.as_deref(), Some("Alice L"));

        let fresh = Settings { active_account: Some("bob@example.com".into()), ..Settings::default() };
        assert_eq!(fresh.own_name(), None);
        let mut first = Settings::default();
        first.set_own_name("bob@example.com", "Bob".into());
        assert_eq!(first.name.as_deref(), Some("Bob"), "with no default yet, the name is the default one");
    }

    #[test]
    fn changing_the_default_keeps_both_nicknames() {
        let mut settings = sample_settings();
        assert!(settings.is_default("Alice+hermes@example.com"));
        settings.make_default("alice.work@example.com");
        assert_eq!(settings.account.as_deref(), Some("alice.work@example.com"));
        assert_eq!(settings.name.as_deref(), Some("Alice at work"));
        assert_eq!(settings.names.get("alice@example.com").map(String::as_str), Some("Alice"));
        assert!(!settings.names.contains_key("alice.work@example.com"));

        let mut first = Settings::default();
        first.make_default("bob@example.com");
        assert_eq!(first.account.as_deref(), Some("bob@example.com"));
    }

    #[test]
    fn forgetting_the_default_promotes_the_only_other_account() {
        let mut settings = sample_settings();
        assert_eq!(settings.forget_account("Alice+hermes@example.com").as_deref(), Some("alice.work@example.com"));
        assert_eq!(settings.account.as_deref(), Some("alice.work@example.com"));
        assert_eq!(settings.name.as_deref(), Some("Alice at work"));
        assert!(settings.names.is_empty());

        let mut other = sample_settings();
        assert_eq!(other.forget_account("alice.work@example.com"), None, "not the default");
        assert_eq!(other.account.as_deref(), Some("alice@example.com"));
        assert!(other.names.is_empty());

        let mut alone = Settings { account: Some("bob@example.com".into()), name: Some("Bob".into()), ..Settings::default() };
        assert_eq!(alone.forget_account("bob@example.com"), None);
        assert_eq!((alone.account, alone.name), (None, None), "no other account to promote");
    }

    #[test]
    fn the_account_in_use_is_not_saved() {
        let settings = Settings { active_account: Some("bob@example.com".into()), ..Settings::default() };
        assert!(!settings.to_toml().unwrap().contains("bob@example.com"));
    }

    #[test]
    fn firebase_section_is_optional_and_readable() {
        let text = "account = \"alice@example.com\"\n\n[firebase]\nuid = \"u1\"\n\
                    database_url = \"https://x.firebaseio.com\"\n";
        let settings = Settings::parse(text).unwrap();
        assert_eq!(settings.firebase.unwrap().database_url.as_deref(), Some("https://x.firebaseio.com"));
        assert!(Settings::default().firebase.is_none());
        assert!(!Settings::parse(text).unwrap().to_toml().unwrap().contains("uid"), "an old uid is dropped");
    }

    #[test]
    fn settings_round_trip_through_file() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("hermes").join(CONFIG_FILE);
        sample_settings().save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), sample_settings());
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.starts_with("# Hermes settings."));
        assert!(!contents.to_lowercase().contains("password ="), "config must not hold a password");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reads_settings_written_by_earlier_versions() {
        let old = "# Hermes settings. The app password is kept in the system keyring, not in this file.\naccount = \"alice@example.com\"\n";
        let settings = Settings::parse(old).unwrap();
        assert_eq!(settings.account.as_deref(), Some("alice@example.com"));
        assert_eq!(settings.name, None);
        assert!(settings.friends.is_empty() && settings.groups.is_empty() && settings.ignored.is_empty());
    }

    #[test]
    fn missing_file_gives_empty_settings() {
        let dir = temp_dir("missing");
        assert_eq!(Settings::load(&dir.join(CONFIG_FILE)).unwrap(), Settings::default());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn malformed_file_is_reported() {
        assert!(Settings::parse("account = [unclosed").is_err());
    }

    #[test]
    fn empty_settings_serialise_to_header_only() {
        assert_eq!(Settings::default().to_toml().unwrap(), CONFIG_HEADER);
    }

    #[test]
    fn base_address_drops_plus_tag_and_case() {
        assert_eq!(base_address("Bob+Hermes@Example.com"), "bob@example.com");
        assert_eq!(base_address("bob@example.com"), "bob@example.com");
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
    fn bare_name_asks_for_full_address() {
        let error = validate_address("bob").unwrap_err().to_string();
        assert!(error.contains("full address"), "unexpected error: {error}");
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
