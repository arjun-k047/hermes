//! Hermes: one-to-one terminal chat carried over ordinary email.
//!
//! The command-line interface provides four commands:
//! - `hermes setup <address>` stores the Gmail app password in the OS keyring
//!   and remembers the address as the default account,
//! - `hermes send <to> <message...>` (alias `s`) sends one chat message over SMTP,
//! - `hermes inbox` (alias `i`) lists recent chat messages over IMAP,
//! - `hermes remove <address>` (alias `rm`) deletes an address's saved app
//!   password and, if it is the default account, clears that default.

mod cli;
mod config;
mod message;
mod secrets;
mod transport;

use anyhow::{Context, Result};
use clap::Parser;

use crate::cli::{Cli, Command};
use crate::message::OutgoingMessage;
use crate::transport::{GmailTransport, Transport};

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli) {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let config_path = config::config_path();
    // `remove` names its address explicitly, so it must work even when no
    // default account is saved; it is handled before account resolution.
    if let Command::Remove { address } = &cli.command {
        return remove(address, config_path.as_deref());
    }
    let saved = match &config_path {
        Some(path) => config::read_saved_account(path)?,
        None => None,
    };
    let account = cli.resolve_account(saved)?;
    match &cli.command {
        Command::Setup { .. } => setup(&account, config_path.as_deref()),
        Command::Send { to, message } => {
            runtime()?.block_on(send(&account, to, &Command::message_text(message)))
        }
        Command::Inbox { limit } => runtime()?.block_on(inbox(&account, *limit)),
        Command::Remove { .. } => unreachable!("handled above"),
    }
}

/// Deletes the saved app password for `address` and clears it as the default
/// account if it is the default, then reports what was removed.
fn remove(address: &str, config_path: Option<&std::path::Path>) -> Result<()> {
    let address = address.trim();
    config::validate_address(address)?;
    let removed_password = secrets::remove(&secrets::entry_for(address)?)?;
    let cleared_default = match config_path {
        Some(path) => config::clear_saved_account_if(path, address)?,
        None => false,
    };
    for line in removal_summary(address, removed_password, cleared_default) {
        println!("{line}");
    }
    Ok(())
}

/// Builds the lines `hermes remove` prints. Never includes the password itself.
fn removal_summary(address: &str, removed_password: bool, cleared_default: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if removed_password {
        lines.push(format!("Removed the saved app password for {address} from the system keyring."));
    }
    if cleared_default {
        lines.push(format!(
            "{address} is no longer the default account; run `hermes setup <address>` to choose one."
        ));
    }
    if lines.is_empty() {
        lines.push(format!("Nothing was saved for {address}; no changes made."));
    }
    lines
}

/// Builds the single-threaded runtime used for network commands.
fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("could not start the async runtime")
}

/// Prompts for the app password without echoing it, saves it in the keyring
/// and remembers `account` as the default account.
fn setup(account: &str, config_path: Option<&std::path::Path>) -> Result<()> {
    println!("Account: {account}");
    println!("Create an app password named \"Hermes\" in your Google Account (2-Step Verification must be on).");
    let password = rpassword::prompt_password("App password: ").context("could not read the password")?;
    let entry = secrets::entry_for(account)?;
    secrets::store(&entry, &password)?;
    println!("Saved in the system keyring. The login is checked the first time you run `hermes send` or `hermes inbox`.");
    match config_path {
        Some(path) => {
            config::write_saved_account(path, account)?;
            println!("Default account saved in {}; `hermes s` and `hermes i` now work without --account.", path.display());
        }
        None => println!("No user configuration folder found; pass --account with each command."),
    }
    Ok(())
}

/// Sends `body` from `account` to the `+hermes` form of `to`.
async fn send(account: &str, to: &str, body: &str) -> Result<()> {
    let recipient = config::plus_address(to)?;
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let outgoing = OutgoingMessage {
        from: account.to_owned(),
        to: recipient.clone(),
        body: body.to_owned(),
        message_id: message::new_message_id(account),
        in_reply_to: None,
        date: unix_now(),
    };
    GmailTransport::new(account, password).send(&outgoing).await?;
    println!("Sent to {recipient}.");
    Ok(())
}

/// Prints up to `limit` of the most recent chat messages for `account`, oldest first.
async fn inbox(account: &str, limit: usize) -> Result<()> {
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let messages = GmailTransport::new(account, password).recent(limit).await?;
    if messages.is_empty() {
        println!("No Hermes messages yet.");
    }
    for message in messages {
        let date = message.date.as_deref().unwrap_or("unknown date");
        println!("[{date}] {}: {}", message.from, message.body);
    }
    Ok(())
}

/// Returns the current time as a Unix timestamp in seconds, or 0 if the clock is before 1970.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::removal_summary;

    #[test]
    fn summary_reports_password_and_default_removed() {
        let lines = removal_summary("alice@example.com", true, true);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("Removed the saved app password for alice@example.com"));
        assert!(lines[1].contains("no longer the default account"));
    }

    #[test]
    fn summary_reports_password_only() {
        let lines = removal_summary("alice@example.com", true, false);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("Removed the saved app password"));
    }

    #[test]
    fn summary_reports_default_only() {
        let lines = removal_summary("alice@example.com", false, true);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("no longer the default account"));
    }

    #[test]
    fn summary_says_plainly_when_nothing_was_saved() {
        assert_eq!(
            removal_summary("bob@example.com", false, false),
            vec!["Nothing was saved for bob@example.com; no changes made.".to_owned()]
        );
    }
}
