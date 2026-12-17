//! Hermes: one-to-one terminal chat carried over ordinary email.
//!
//! The command-line interface provides three commands:
//! - `hermes setup <address>` stores the Gmail app password in the OS keyring
//!   and remembers the address as the default account,
//! - `hermes send <to> <message...>` (alias `s`) sends one chat message over SMTP,
//! - `hermes inbox` (alias `i`) lists recent chat messages over IMAP.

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
    }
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
