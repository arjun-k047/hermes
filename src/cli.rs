//! Command-line interface definition.

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};

use crate::config;

/// One-to-one terminal chat carried over ordinary email.
#[derive(Debug, Parser)]
#[command(name = "hermes", version, about)]
pub struct Cli {
    /// Your Gmail address. Overrides the account saved by `hermes setup`;
    /// can also be set with the HERMES_ACCOUNT variable.
    #[arg(long, short = 'a', env = "HERMES_ACCOUNT", global = true)]
    pub account: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Save your app password in the system keyring and remember your address.
    Setup {
        /// Your Gmail address, for example you@example.com.
        #[arg(value_name = "ADDRESS")]
        address: Option<String>,
    },
    /// Send one chat message; the rest of the line is the message.
    #[command(visible_alias = "s")]
    Send {
        /// Recipient's full address, for example friend@example.com. A plain
        /// address is sent to its +hermes form.
        to: String,
        /// Message text. No quotes needed; everything after the address is sent.
        #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
        message: Vec<String>,
    },
    /// Show recent chat messages from the Hermes folder.
    #[command(visible_alias = "i")]
    Inbox {
        /// Number of most recent messages to show.
        #[arg(long, short = 'n', default_value_t = 20)]
        limit: usize,
    },
    /// Remove an address's saved app password, and its default-account setting if it is the default.
    #[command(visible_alias = "rm")]
    Remove {
        /// Address whose saved app password should be removed.
        #[arg(value_name = "ADDRESS")]
        address: String,
    },
}

impl Command {
    /// Returns the message text for `send`, joining the words with single spaces.
    pub fn message_text(words: &[String]) -> String {
        words.join(" ")
    }
}

impl Cli {
    /// Resolves the account to use.
    ///
    /// Order: the address given to `hermes setup`, then `--account` or
    /// `HERMES_ACCOUNT`, then the default saved by `hermes setup`.
    pub fn resolve_account(&self, saved: Option<String>) -> Result<String> {
        let positional = match &self.command {
            Command::Setup { address } => address.clone(),
            _ => None,
        };
        let Some(account) = positional.or_else(|| self.account.clone()).or(saved) else {
            bail!("no account set; run `hermes setup you@gmail.com` once, or pass --account");
        };
        let account = account.trim().to_owned();
        config::validate_address(&account)?;
        Ok(account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("valid arguments")
    }

    fn words(text: &str) -> Vec<String> {
        text.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn parses_send_with_unquoted_message() {
        let cli = parse(&["hermes", "send", "bob@example.com", "hello", "there"]);
        assert_eq!(cli.command, Command::Send { to: "bob@example.com".into(), message: words("hello there") });
        if let Command::Send { message, .. } = &cli.command {
            assert_eq!(Command::message_text(message), "hello there");
        }
    }

    #[test]
    fn quoted_message_still_works() {
        let cli = parse(&["hermes", "send", "bob@example.com", "hi there"]);
        let Command::Send { message, .. } = &cli.command else { panic!("expected send") };
        assert_eq!(Command::message_text(message), "hi there");
    }

    #[test]
    fn message_may_contain_dashes() {
        let cli = parse(&["hermes", "s", "bob@example.com", "see", "-n", "--help", "later"]);
        let Command::Send { message, .. } = &cli.command else { panic!("expected send") };
        assert_eq!(Command::message_text(message), "see -n --help later");
    }

    #[test]
    fn short_aliases() {
        assert!(matches!(parse(&["hermes", "s", "bob@example.com", "hi"]).command, Command::Send { .. }));
        assert_eq!(parse(&["hermes", "i"]).command, Command::Inbox { limit: 20 });
        assert_eq!(parse(&["hermes", "i", "-n", "5"]).command, Command::Inbox { limit: 5 });
    }

    #[test]
    fn setup_takes_address_as_argument() {
        let cli = parse(&["hermes", "setup", "alice@example.com"]);
        assert_eq!(cli.command, Command::Setup { address: Some("alice@example.com".into()) });
        assert_eq!(cli.resolve_account(None).unwrap(), "alice@example.com");
    }

    #[test]
    fn account_flag_overrides_saved_default() {
        let cli = parse(&["hermes", "--account", "alice@example.com", "i"]);
        assert_eq!(cli.resolve_account(Some("saved@example.com".into())).unwrap(), "alice@example.com");
    }

    #[test]
    fn account_flag_works_after_subcommand() {
        let cli = parse(&["hermes", "inbox", "-n", "5", "--account", "alice@example.com"]);
        assert_eq!(cli.command, Command::Inbox { limit: 5 });
        assert_eq!(cli.resolve_account(None).unwrap(), "alice@example.com");
    }

    #[test]
    fn saved_default_is_used_without_flag() {
        let cli = Cli { account: None, command: Command::Inbox { limit: 20 } };
        assert_eq!(cli.resolve_account(Some("saved@example.com".into())).unwrap(), "saved@example.com");
    }

    #[test]
    fn send_requires_recipient_and_message() {
        assert!(Cli::try_parse_from(["hermes", "send", "bob@example.com"]).is_err());
        assert!(Cli::try_parse_from(["hermes", "s"]).is_err());
    }

    #[test]
    fn parses_remove_and_its_alias() {
        let expected = Command::Remove { address: "alice@example.com".into() };
        assert_eq!(parse(&["hermes", "remove", "alice@example.com"]).command, expected);
        assert_eq!(parse(&["hermes", "rm", "alice@example.com"]).command, expected);
        assert!(Cli::try_parse_from(["hermes", "rm"]).is_err());
    }

    #[test]
    fn missing_account_is_explained() {
        let cli = Cli { account: None, command: Command::Inbox { limit: 1 } };
        let error = cli.resolve_account(None).unwrap_err().to_string();
        assert!(error.contains("hermes setup"), "unexpected error: {error}");
    }

    #[test]
    fn invalid_account_is_rejected() {
        let cli = Cli { account: Some("not-an-address".into()), command: Command::Inbox { limit: 1 } };
        assert!(cli.resolve_account(None).is_err());
    }
}
