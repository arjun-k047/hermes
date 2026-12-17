//! Command-line interface definition.

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};

use crate::config;

/// One-to-one terminal chat carried over ordinary email.
#[derive(Debug, Parser)]
#[command(name = "hermes", version, about)]
pub struct Cli {
    /// Your Gmail address. Can also be set with the HERMES_ACCOUNT variable.
    #[arg(long, short = 'a', env = "HERMES_ACCOUNT", global = true)]
    pub account: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Save your Gmail app password in the system keyring.
    Setup,
    /// Send one chat message. A plain address is sent to its +hermes form.
    Send {
        /// Recipient address, for example friend@example.com.
        to: String,
        /// Message text. Quote it if it contains spaces.
        message: String,
    },
    /// Show recent chat messages from the Hermes folder.
    Inbox {
        /// Number of most recent messages to show.
        #[arg(long, short = 'n', default_value_t = 20)]
        limit: usize,
    },
}

impl Cli {
    /// Returns the validated account address, or explains how to provide one.
    pub fn account(&self) -> Result<String> {
        let Some(account) = self.account.as_deref().map(str::trim) else {
            bail!("no account given; pass --account you@example.com or set HERMES_ACCOUNT");
        };
        config::validate_address(account)?;
        Ok(account.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("valid arguments")
    }

    #[test]
    fn parses_send() {
        let cli = parse(&["hermes", "--account", "alice@example.com", "send", "bob@example.com", "hi there"]);
        assert_eq!(cli.command, Command::Send { to: "bob@example.com".into(), message: "hi there".into() });
        assert_eq!(cli.account().unwrap(), "alice@example.com");
    }

    #[test]
    fn parses_inbox_with_default_limit() {
        let cli = parse(&["hermes", "-a", "alice@example.com", "inbox"]);
        assert_eq!(cli.command, Command::Inbox { limit: 20 });
    }

    #[test]
    fn account_flag_works_after_subcommand() {
        let cli = parse(&["hermes", "inbox", "-n", "5", "--account", "alice@example.com"]);
        assert_eq!(cli.command, Command::Inbox { limit: 5 });
        assert_eq!(cli.account().unwrap(), "alice@example.com");
    }

    #[test]
    fn send_requires_recipient_and_message() {
        assert!(Cli::try_parse_from(["hermes", "send", "bob@example.com"]).is_err());
    }

    #[test]
    fn missing_account_is_explained() {
        let cli = Cli { account: None, command: Command::Inbox { limit: 1 } };
        let error = cli.account().unwrap_err().to_string();
        assert!(error.contains("HERMES_ACCOUNT"), "unexpected error: {error}");
    }

    #[test]
    fn invalid_account_is_rejected() {
        let cli = Cli { account: Some("not-an-address".into()), command: Command::Setup };
        assert!(cli.account().is_err());
    }
}
