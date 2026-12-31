//! Hermes: terminal chat with live delivery through Firebase, and Gmail as a
//! fallback.
//!
//! Commands:
//! - `hermes setup <address> [--name <nickname>]` stores the Gmail app
//!   password in the OS keyring and remembers the address and the user's
//!   nickname,
//! - `hermes send <recipients> <message...>` (alias `s`) sends one chat
//!   message over SMTP to friends, groups or addresses,
//! - `hermes inbox` (alias `i`) lists recent chat messages over IMAP,
//! - `hermes watch` (alias `w`) stays open as a chat window: it prints new
//!   messages from friends as they arrive, using IMAP IDLE, and sends lines
//!   typed into the same window,
//! - `hermes add`, `hermes friends` and `hermes group` manage friends and
//!   groups; `hermes add` also sends the new friend an invitation,
//! - `hermes invite`, `hermes requests`, `hermes accept` and `hermes ignore`
//!   handle invitations and chat requests (see [`invite`]),
//! - `hermes verify <friend>` and `hermes key` check and manage encryption
//!   keys (see [`keys`]),
//! - `hermes remove <name or address>` (alias `rm`) removes a friend, a group,
//!   or an address's saved app password and default-account setting,
//! - `hermes` on its own runs the setup wizard the first time (see [`wizard`]),
//! - `hermes sign-out [--everywhere]` signs out on this computer, or ends
//!   every sign-in of the account by setting a new Hermes password.

#[cfg(test)]
mod attacks;
mod carrier;
mod chat;
mod cloud;
mod cli;
mod config;
mod console;
mod contacts;
mod firebase;
mod history;
mod history_key;
mod invite;
mod keys;
mod message;
#[cfg(test)]
mod rules;
mod seal;
mod secrets;
mod style;
#[cfg(test)]
mod testing;
mod transport;
mod view;
mod watch;
mod wizard;

use std::cell::RefCell;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;

use crate::carrier::{Carrier, Delivery};
use crate::cli::{Cli, Command, KeyAction};
use crate::config::Settings;
use crate::history_key::HistoryKey;
use crate::message::OutgoingMessage;
use crate::style::Style;

/// Messages from the history shown when the chat window opens.
const EARLIER_SHOWN: usize = 20;

fn main() {
    // `hermes` on its own: the setup wizard the first time, a short note after.
    if std::env::args_os().len() == 1 {
        if let Err(error) = first_run() {
            eprintln!("error: {error:#}");
            std::process::exit(1);
        }
        return;
    }
    let cli = Cli::parse();
    if let Err(error) = run(cli) {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let config_path = config::config_path();
    let mut settings = match &config_path {
        Some(path) => Settings::load(path)?,
        None => Settings::default(),
    };
    let path = config_path.as_deref();
    // The account in use, when one is known, decides which nickname is shown.
    settings.active_account = cli.resolve_account(settings.account.clone()).ok();

    // Commands that manage saved data name everything they need, so they run
    // without a default account.
    match &cli.command {
        Command::Remove { target } => return remove(target, &mut settings, path),
        Command::Add { nickname, address, no_hello } => {
            // The invitation needs an account; without one the friend is still saved.
            let account = settings.active_account.clone();
            return add(nickname, address, !*no_hello, account.as_deref(), &mut settings, path);
        }
        Command::Group { name, members } => return group(name, members, &mut settings, path),
        Command::Ignore { address } => return ignore(address, &mut settings, path),
        Command::Key { action: KeyAction::Export { history: true } } => return export_history_key(),
        Command::Key { action: KeyAction::Import { history: true } } => return import_history_key(path),
        Command::Friends => {
            view::friends_listing(&settings).iter().for_each(|line| println!("{line}"));
            return Ok(());
        }
        _ => {}
    }

    let account = cli.resolve_account(settings.account.clone())?;
    settings.active_account = Some(account.clone());
    match &cli.command {
        Command::Setup { name, firebase: true, make_default, .. } => {
            setup_firebase(&account, name.as_deref(), *make_default, &mut settings, path)
        }
        Command::Setup { name, firebase: false, make_default, .. } => {
            setup(&account, name.as_deref(), *make_default, &mut settings, path)
        }
        Command::Send { to, plain, message } => {
            runtime()?.block_on(send(&account, &settings, to, &Command::message_text(message), *plain))
        }
        Command::Verify { friend } => runtime()?.block_on(verify(&account, &settings, friend)),
        Command::Key { action } => runtime()?.block_on(key(&account, &settings, action)),
        Command::Inbox { limit } => runtime()?.block_on(inbox(&account, &settings, *limit)),
        Command::Watch { quiet, all } => runtime()?.block_on(watch(&account, &settings, path, !*quiet, *all)),
        Command::Invite => {
            println!("Send this line to a friend. When they run it, you get their chat request:");
            println!("  {}", invite::invite_command(&settings, &account)?);
            Ok(())
        }
        Command::Requests { limit } => runtime()?.block_on(requests(&account, &settings, *limit)),
        Command::DeleteAccount { yes } => delete_account(&account, *yes, &mut settings, path),
        Command::SignOut { everywhere } => sign_out(&account, *everywhere, &settings),
        Command::Accept { address, name } => {
            runtime()?.block_on(accept(&account, address, name.as_deref(), &mut settings, path))
        }
        Command::Remove { .. }
        | Command::Add { .. }
        | Command::Group { .. }
        | Command::Ignore { .. }
        | Command::Friends => {
            unreachable!("handled above")
        }
    }
}

/// Writes `settings` to the settings file, or explains why it cannot.
fn save(settings: &Settings, path: Option<&Path>) -> Result<()> {
    let Some(path) = path else {
        bail!("no user configuration folder found, so nothing can be saved");
    };
    settings.save(path)
}

/// Saves a friend for `hermes add` and, when `hello` is set and the address
/// is new, sends them an invitation from `account`.
fn add(
    nickname: &str,
    address: &str,
    hello: bool,
    account: Option<&str>,
    settings: &mut Settings,
    path: Option<&Path>,
) -> Result<()> {
    if let Some(account) = account {
        refuse_own_address(address, account)?;
    }
    let new_address = contacts::nickname_for(settings, address).is_none();
    println!("{}", save_friend(settings, nickname, address, path)?);
    if !hello || !new_address {
        return Ok(());
    }
    let Some(account) = account else {
        println!("No invitation was sent because no account is set up; run `hermes setup` first.");
        return Ok(());
    };
    let outgoing = notice(account, settings, address, message::Kind::Invite)?;
    let sent = Carrier::open(account, settings).and_then(|carrier| {
        runtime()?.block_on(async {
            // Accepting them first lets their answer reach a Firebase inbox.
            carrier.accept_contact(address).await?;
            carrier.send(&outgoing).await
        })
    });
    let delivery = sent.context("the friend was saved, but the invitation could not be sent")?;
    println!("Sent an invitation to {}.", delivery_summary(&delivery));
    Ok(())
}

/// Refuses to save the user's own address as a friend.
fn refuse_own_address(address: &str, account: &str) -> Result<()> {
    if config::base_address(address) == config::base_address(account) {
        bail!("{} is your own address ({account}); friends are the people you chat with", address.trim());
    }
    Ok(())
}

/// Describes who a message reached and how, for example
/// `bob+hermes@example.com` or `bob+hermes@example.com on Hermes and
/// carol+hermes@example.com by Gmail`.
fn delivery_summary(delivery: &Delivery) -> String {
    match (delivery.firebase.is_empty(), delivery.gmail.is_empty()) {
        (false, false) => {
            format!("{} on Hermes and {} by Gmail", delivery.firebase.join(", "), delivery.gmail.join(", "))
        }
        (false, true) => delivery.firebase.join(", "),
        _ => delivery.gmail.join(", "),
    }
}

/// Builds an invitation or acceptance from `account` to `address`.
fn notice(account: &str, settings: &Settings, address: &str, kind: message::Kind) -> Result<OutgoingMessage> {
    let recipients = contacts::Recipients { addresses: vec![config::plus_address(address.trim())?], group: None };
    let sender = settings.own_name().map_or_else(|| account.to_owned(), str::to_owned);
    let body = match kind {
        message::Kind::Accept => invite::accept_text(&sender),
        message::Kind::Invite | message::Kind::Chat => invite::invite_text(&sender, account),
    };
    Ok(OutgoingMessage { kind, ..outgoing_message(account, settings, &recipients, &body) })
}

/// Lists chat requests for `hermes requests`.
async fn requests(account: &str, settings: &Settings, limit: usize) -> Result<()> {
    let invitations = Carrier::open(account, settings)?.invitations(limit).await?;
    let pending = invite::pending_requests(&invitations, settings, account);
    if pending.is_empty() {
        println!("No chat requests.");
    }
    for request in &pending {
        println!("{}", invite::request_line(request, false));
    }
    Ok(())
}

/// Accepts a chat request for `hermes accept`: saves the sender as a friend
/// and sends them an acceptance.
///
/// Without `--name`, the nickname comes from the display name on the latest
/// request, when it can be read, or from the address.
async fn accept(
    account: &str,
    address: &str,
    nickname: Option<&str>,
    settings: &mut Settings,
    path: Option<&Path>,
) -> Result<()> {
    let carrier = Carrier::open(account, settings)?;
    let known_name = match nickname {
        Some(_) => None,
        None => carrier.invitations(50).await.ok().and_then(|invitations| {
            let sender = config::base_address(address);
            invite::pending_requests(&invitations, settings, account)
                .into_iter()
                .find(|request| request.address == sender)
                .and_then(|request| request.name)
        }),
    };
    let saved = save_acceptance(settings, address, nickname, known_name.as_deref(), path)?;
    println!("{saved}");
    let outgoing = notice(account, settings, address, message::Kind::Accept)?;
    let sent = async {
        carrier.accept_contact(address).await?;
        carrier.send(&outgoing).await
    };
    sent.await.context("the friend was saved, but the acceptance could not be sent")?;
    println!("Sent an acceptance, so the chat opens on their side too.");
    Ok(())
}

/// Accepts a request, writes the settings file, and returns the line to show.
/// Shared by `hermes accept` and the watch window's `/accept`.
fn save_acceptance(
    settings: &mut Settings,
    address: &str,
    nickname: Option<&str>,
    known_name: Option<&str>,
    path: Option<&Path>,
) -> Result<String> {
    let mut updated = settings.clone();
    let nickname = invite::accept(&mut updated, address, nickname, known_name)?;
    save(&updated, path)?;
    *settings = updated;
    Ok(format!("Accepted {}; saved as friend {nickname}.", config::base_address(address)))
}

/// Hides chat requests from an address for `hermes ignore`.
fn ignore(address: &str, settings: &mut Settings, path: Option<&Path>) -> Result<()> {
    println!("{}", save_ignored(settings, address, path)?);
    Ok(())
}

/// Adds an address to the ignore list, writes the settings file, and returns
/// the line to show. Shared by `hermes ignore` and the watch window's `/ignore`.
fn save_ignored(settings: &mut Settings, address: &str, path: Option<&Path>) -> Result<String> {
    let mut updated = settings.clone();
    let added = invite::ignore(&mut updated, address)?;
    let address = config::base_address(address);
    if !added {
        return Ok(format!("Requests from {address} were already hidden."));
    }
    save(&updated, path)?;
    *settings = updated;
    Ok(format!("Requests from {address} are now hidden."))
}

/// Adds or updates a friend, writes the settings file, and returns the line
/// to show. Shared by `hermes add` and the watch window's `/add`.
///
/// The change is written to disk before `settings` is updated, so if saving
/// fails the in-memory settings stay as they were.
fn save_friend(settings: &mut Settings, nickname: &str, address: &str, path: Option<&Path>) -> Result<String> {
    let mut updated_settings = settings.clone();
    let updated = contacts::add_friend(&mut updated_settings, nickname, address)?;
    save(&updated_settings, path)?;
    *settings = updated_settings;
    let nickname = contacts::validate_nickname(nickname)?;
    let verb = if updated { "Updated" } else { "Added" };
    Ok(format!("{verb} friend {nickname} ({}).", address.trim()))
}

/// Saves a named group for `hermes group`.
fn group(name: &str, members: &str, settings: &mut Settings, path: Option<&Path>) -> Result<()> {
    println!("{}", save_group(settings, name, members, path)?);
    Ok(())
}

/// Creates or replaces a named group, writes the settings file, and returns
/// the line to show. Shared by `hermes group` and the watch window's `/group`.
///
/// Like [`save_friend`], the change is written to disk before `settings` is
/// updated, so if saving fails the in-memory settings stay as they were.
fn save_group(settings: &mut Settings, name: &str, members: &str, path: Option<&Path>) -> Result<String> {
    let mut updated_settings = settings.clone();
    let updated = contacts::set_group(&mut updated_settings, name, members)?;
    save(&updated_settings, path)?;
    *settings = updated_settings;
    let name = contacts::validate_nickname(name)?;
    let verb = if updated { "Updated" } else { "Saved" };
    Ok(format!("{verb} group {name}: {}.", settings.groups[&name].join(", ")))
}

/// Removes a friend or group by name, or by address an account's saved app
/// password, Firebase sign-in and default-account setting, then reports what
/// was removed.
fn remove(target: &str, settings: &mut Settings, path: Option<&Path>) -> Result<()> {
    let target = target.trim();
    let lines = if target.contains('@') {
        config::validate_address(target)?;
        let default_account = settings
            .account
            .as_deref()
            .is_some_and(|saved| saved.eq_ignore_ascii_case(target));
        let removal = Removal {
            app_password: secrets::remove(&secrets::entry_for(target)?)?,
            firebase_sign_in: secrets::remove(&secrets::firebase_entry_for(target)?)?,
            default_account,
        };
        let had_name = settings.names.remove(&config::base_address(target)).is_some();
        if default_account {
            settings.account = None;
        }
        if default_account || had_name {
            save(settings, path)?;
        }
        removal_summary(target, removal)
    } else {
        let name = contacts::validate_nickname(target)?;
        if let Some(address) = contacts::remove_friend(settings, &name) {
            save(settings, path)?;
            // Another nickname may still stand for the same person.
            let account = settings.active_account.as_deref();
            if contacts::nickname_for(settings, &address).is_none()
                && let Some(account) = account
                && let Err(error) = revoke_on_firebase(account, settings, &address)
            {
                eprintln!(
                    "warning: messages from {address} are no longer shown, but Firebase still lets them into your \
                     inbox: {error:#}. To stop that, add and remove them again when you are online."
                );
            }
            vec![format!("Removed friend {name} ({address}).")]
        } else if contacts::remove_group(settings, &name) {
            save(settings, path)?;
            vec![format!("Removed group {name}.")]
        } else {
            vec![format!("Nothing was saved for {name}; no changes made.")]
        }
    };
    lines.iter().for_each(|line| println!("{line}"));
    Ok(())
}

/// Takes `address` off the people `account` accepts messages from on
/// Firebase. Does nothing when `account` has no Hermes sign-in here.
fn revoke_on_firebase(account: &str, settings: &Settings, address: &str) -> Result<()> {
    if secrets::load_optional(&secrets::firebase_entry_for(account)?)?.is_none() {
        return Ok(());
    }
    let carrier = Carrier::open(account, settings)?;
    runtime()?.block_on(carrier.revoke_contact(address)).map(drop)
}

/// What `hermes remove <address>` removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Removal {
    app_password: bool,
    firebase_sign_in: bool,
    default_account: bool,
}

/// Builds the lines `hermes remove <address>` prints. Never includes a secret itself.
fn removal_summary(address: &str, removal: Removal) -> Vec<String> {
    let mut lines = Vec::new();
    if removal.app_password {
        lines.push(format!("Removed the saved app password for {address} from the system keyring."));
    }
    if removal.firebase_sign_in {
        lines.push(format!("Removed the saved Hermes sign-in for {address} from the system keyring."));
    }
    if removal.default_account {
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

/// Asks for the user's nickname until a valid one or an empty line is entered.
///
/// An empty line keeps the current nickname (or none). End of input is
/// treated like an empty line.
fn prompt_nickname(current: Option<&str>) -> Result<Option<String>> {
    let stdin = std::io::stdin();
    loop {
        match current {
            Some(current) => print!("Nickname shown to the people you chat with [Enter keeps {current}]: "),
            None => print!("Nickname shown to the people you chat with [Enter to skip]: "),
        }
        std::io::stdout().flush()?;
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 || line.trim().is_empty() {
            return Ok(None);
        }
        match contacts::validate_display_name(&line) {
            Ok(name) => return Ok(Some(name)),
            Err(error) => println!("{error}"),
        }
    }
}

/// Name of the Gmail filter file the wizard writes next to the settings.
const FILTER_FILE: &str = "hermes-filter.xml";

/// `hermes` with no command: runs the setup wizard when no account is set
/// up yet, and otherwise says which account is in use and where to go next.
fn first_run() -> Result<()> {
    let config_path = config::config_path();
    let mut settings = match &config_path {
        Some(path) => Settings::load(path)?,
        None => Settings::default(),
    };
    if let Some(account) = settings.account.clone() {
        println!("Hermes is set up; your default account is {account}.");
        println!("`hermes watch` opens the chat window, and `hermes --help` lists every command.");
        return Ok(());
    }
    let mut steps = WizardSteps { settings: &mut settings, path: config_path.as_deref() };
    wizard::run(&mut ConsolePrompt, &mut steps).map(drop)
}

/// The wizard's questions, in the terminal.
struct ConsolePrompt;

impl wizard::Prompt for ConsolePrompt {
    fn ask(&mut self, question: &str) -> Result<Option<String>> {
        print!("{question}");
        std::io::stdout().flush()?;
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line)? == 0 {
            return Ok(None);
        }
        Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()))
    }

    fn secret(&mut self, question: &str) -> Result<String> {
        rpassword::prompt_password(question).context("could not read the password")
    }

    fn say(&mut self, text: &str) {
        println!("{text}");
    }
}

/// The wizard's work, done as `hermes setup` does it.
struct WizardSteps<'a> {
    settings: &'a mut Settings,
    path: Option<&'a Path>,
}

impl wizard::Steps for WizardSteps<'_> {
    fn firebase(&mut self, account: &str) -> Result<()> {
        setup_firebase(account, None, true, self.settings, self.path)
    }

    fn check_gmail(
        &mut self,
        account: &str,
        password: &str,
    ) -> Result<std::result::Result<wizard::GmailCheck, wizard::GmailFailure>> {
        let gmail = transport::GmailTransport::new(account, password.to_owned(), carrier::open_keys(account)?);
        println!("Checking the Gmail login...");
        Ok(runtime()?.block_on(gmail.check()))
    }

    fn save_gmail(&mut self, account: &str, password: &str, nickname_known: bool) -> Result<()> {
        secrets::store(&secrets::entry_for(account)?, password)?;
        println!("Saved the app password in the system keyring.");
        let name = if nickname_known { None } else { prompt_nickname(self.settings.own_name())? };
        remember_account(self.settings, account, name, true, self.path)
    }

    fn write_filter(&mut self, account: &str) -> Result<PathBuf> {
        let file = match self.path {
            Some(path) => path.with_file_name(FILTER_FILE),
            None => PathBuf::from(FILTER_FILE),
        };
        if let Some(folder) = file.parent().filter(|folder| !folder.as_os_str().is_empty()) {
            std::fs::create_dir_all(folder)?;
        }
        std::fs::write(&file, wizard::filter_xml(account)?)
            .with_context(|| format!("could not write {}", file.display()))?;
        Ok(file)
    }
}

/// Saves the app password in the keyring and remembers `account` and the
/// user's nickname in the settings file.
fn setup(account: &str, name: Option<&str>, make_default: bool, settings: &mut Settings, path: Option<&Path>) -> Result<()> {
    println!("Account: {account}");
    let name = match name {
        Some(name) => Some(contacts::validate_display_name(name)?),
        None => prompt_nickname(settings.own_name())?,
    };
    println!("Create an app password named \"Hermes\" in your Google Account (2-Step Verification must be on).");
    let password = rpassword::prompt_password("App password: ").context("could not read the password")?;
    let entry = secrets::entry_for(account)?;
    secrets::store(&entry, &password)?;
    println!("Saved in the system keyring. The login is checked the first time you run `hermes send` or `hermes inbox`.");
    remember_account(settings, account, name, make_default, path)
}

/// Records `account` and its nickname after setup, and says how to use it.
///
/// The first account set up becomes the default. A later one becomes the
/// default only with `--default`; otherwise the default stays as it was and
/// the new account is used with `--account` or `HERMES_ACCOUNT`.
fn remember_account(
    settings: &mut Settings,
    account: &str,
    name: Option<String>,
    make_default: bool,
    path: Option<&Path>,
) -> Result<()> {
    let is_default = make_default || settings.account.is_none() || settings.is_default(account);
    if is_default {
        settings.make_default(account);
    }
    if let Some(name) = name {
        settings.set_own_name(account, name);
    }
    let Some(path) = path else {
        println!("No user configuration folder found; pass --account with each command.");
        return Ok(());
    };
    settings.save(path)?;
    let shown = settings.own_name().unwrap_or("(no nickname)").to_owned();
    if is_default {
        println!("Saved {account} as your default account and {shown} as its nickname in {}.", path.display());
    } else {
        let current = settings.account.as_deref().unwrap_or_default();
        println!("Saved {shown} as the nickname of {account} in {}.", path.display());
        println!(
            "Your default account stays {current}. To use {account}, add --account {account} to a command, or for \
             one window run `set HERMES_ACCOUNT={account}` in cmd (`$env:HERMES_ACCOUNT = \"{account}\"` in \
             PowerShell). `hermes setup {account} --default` makes it the default."
        );
    }
    Ok(())
}

/// Signs up or signs in to Hermes on Firebase for `account`, has the address
/// verified by email, and remembers the sign-in.
///
/// The Hermes password is used only here. Firebase answers with a refresh
/// token, which is kept in the system keyring; the password is not stored.
fn setup_firebase(
    account: &str,
    name: Option<&str>,
    make_default: bool,
    settings: &mut Settings,
    path: Option<&Path>,
) -> Result<()> {
    let project = firebase_project(settings)?;
    let email = config::base_address(account);
    println!("Account: {email}");
    let name = match name {
        Some(name) => Some(contacts::validate_display_name(name)?),
        None => prompt_nickname(settings.own_name())?,
    };

    let auth = cloud::Auth::new(project.clone())?;
    let rt = runtime()?;
    println!("Your Hermes password signs you in to Hermes. It is not your Gmail password.");
    let password = rpassword::prompt_password("Hermes password: ").context("could not read the password")?;
    let mut tokens = match rt.block_on(auth.sign_in(&email, &password)) {
        Ok(tokens) => {
            println!("Signed in to your Hermes account.");
            if firebase::check_new_password(&password, None).is_err() {
                println!(
                    "Your Hermes password is shorter than {} characters. `hermes sign-out --everywhere` sets a \
                     longer one.",
                    firebase::MIN_PASSWORD_CHARS
                );
            }
            tokens
        }
        // A wrong password and a missing account look the same; creating
        // the account tells them apart.
        Err(error) if matches!(error.downcast_ref(), Some(firebase::AuthError::BadCredentials)) => {
            let again = rpassword::prompt_password("No account with this password yet. Type it again to create one: ")
                .context("could not read the password")?;
            if again != password {
                bail!("the two passwords differ; no account was created");
            }
            firebase::check_new_password(&password, None).context("no account was created")?;
            match rt.block_on(auth.sign_up(&email, &password)) {
                Ok(tokens) => {
                    println!("Created your Hermes account.");
                    tokens
                }
                Err(error) if matches!(error.downcast_ref(), Some(firebase::AuthError::EmailExists)) => {
                    if confirm(&format!(
                        "{email} already has a Hermes account with another password. Send a password-reset email?"
                    ))? {
                        rt.block_on(auth.send_password_reset(&email))?;
                        println!("Sent. Choose a new password with the link in it, then run this setup again.");
                    }
                    bail!("not signed in");
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };

    if !rt.block_on(auth.email_verified(&tokens.id_token))? {
        rt.block_on(auth.send_verification(&tokens.id_token))?;
        println!("A verification email was sent to {email}. Open the link in it, then press Enter here.");
        loop {
            if !wait_for_enter()? {
                bail!("setup stopped before {email} was verified; run `hermes setup --firebase` again");
            }
            if rt.block_on(auth.email_verified(&tokens.id_token))? {
                break;
            }
            println!("Not verified yet. Open the link in the email (it may be in spam), then press Enter.");
        }
        // Only ID tokens issued after verification carry the verified claim
        // that the database rules ask for.
        tokens = rt.block_on(auth.refresh(&tokens.refresh_token))?;
    }
    println!("{email} is verified.");

    secrets::store_token(&secrets::firebase_entry_for(account)?, &tokens.refresh_token)?;
    let cloud = cloud::Cloud::open(project, account, carrier::open_keys(account)?)?
        .context("the sign-in was saved but could not be read back from the keyring")?;
    let found = rt.block_on(async {
        cloud.register().await?;
        if let Err(error) = cloud.ready().await {
            eprintln!("warning: you cannot send or read encrypted messages here yet: {error:#}");
        }
        cloud.sync_contacts(&contacts::friend_addresses(settings)).await
    })?;

    remember_account(settings, account, name, make_default, path)?;
    println!("Signed in to Hermes. {found} of your saved friends already use it; messages to them go through Hermes.");
    Ok(())
}

/// The Firebase project from the settings, or the one built into this copy.
fn firebase_project(settings: &Settings) -> Result<firebase::FirebaseConfig> {
    let section = settings.firebase.clone().unwrap_or_default();
    let Some(project) = firebase::resolve_config(
        section.api_key.as_deref(),
        section.database_url.as_deref(),
        (firebase::BUILT_IN_API_KEY, firebase::BUILT_IN_DATABASE_URL),
    ) else {
        bail!(
            "this copy of Hermes does not know the Hermes Firebase project; add api_key and database_url \
             under [firebase] in the settings file"
        );
    };
    project
}

/// Signs `account` out of Hermes on this computer, or with `everywhere`
/// ends every sign-in of it by setting a new Hermes password.
///
/// Removing the sign-in here does not cancel it at Firebase, so a copy of it
/// made elsewhere keeps working; only a new password ends those. With
/// `everywhere` this computer is signed in again with the new password.
fn sign_out(account: &str, everywhere: bool, settings: &Settings) -> Result<()> {
    let entry = secrets::firebase_entry_for(account)?;
    if !everywhere {
        if secrets::remove(&entry)? {
            println!("Signed out of Hermes on this computer for {account}.");
        } else {
            println!("{account} was not signed in to Hermes on this computer.");
        }
        println!(
            "A copy of the sign-in made on another computer keeps working; `hermes sign-out --everywhere` ends \
             those too."
        );
        return Ok(());
    }
    let auth = cloud::Auth::new(firebase_project(settings)?)?;
    let email = config::base_address(account);
    println!("This ends every sign-in of {email}, on every computer, by choosing a new Hermes password.");
    let current = rpassword::prompt_password("Current Hermes password: ").context("could not read the password")?;
    let new = rpassword::prompt_password(format!(
        "New Hermes password (at least {} characters): ",
        firebase::MIN_PASSWORD_CHARS
    ))
    .context("could not read the password")?;
    firebase::check_new_password(&new, Some(&current)).context("the password was not changed")?;
    let again = rpassword::prompt_password("Type the new password again: ").context("could not read the password")?;
    if again != new {
        bail!("the two new passwords differ; the password was not changed");
    }
    let tokens = runtime()?.block_on(auth.sign_out_everywhere(&email, &current, &new))?;
    secrets::store_token(&entry, &tokens.refresh_token)?;
    println!("Done. Every other sign-in of {email} has ended; this computer is signed in with the new password.");
    println!(
        "On your other computers, run `hermes setup {email} --firebase` with the new password. A sign-in that was \
         open elsewhere can still read for up to an hour."
    );
    Ok(())
}

/// Deletes `account`'s Hermes account on Firebase: the messages stored for
/// it, the friends it accepted and its address entry, then the account
/// itself, the sign-in saved here and its nickname.
///
/// Messages it sent stay with the people who received them. A Gmail app
/// password saved for the address is kept; `hermes remove <address>`
/// deletes that.
fn delete_account(account: &str, yes: bool, settings: &mut Settings, path: Option<&Path>) -> Result<()> {
    let carrier = Carrier::open(account, settings)?;
    let Some(cloud) = &carrier.cloud else {
        bail!("{account} has no Hermes sign-in on this computer, so there is no Hermes account to delete here");
    };
    if !yes {
        println!(
            "This deletes the Hermes account of {account}: its messages on Firebase, the friends it accepted and the \
             account itself. Messages it sent stay with the people who received them, and the history on this \
             computer stays here."
        );
        print!("Type {account} to confirm: ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        if config::base_address(&line) != config::base_address(account) {
            bail!("not confirmed; nothing was deleted");
        }
    }
    let rt = runtime()?;
    let deleted = rt.block_on(cloud.delete_data())?;
    println!("Deleted {deleted} stored messages, the accepted friends and the address entry of {account}.");
    match rt.block_on(cloud.delete_auth_account()) {
        Ok(()) => {}
        Err(error) if matches!(error.downcast_ref(), Some(firebase::AuthError::SignInTooOld)) => {
            println!("Firebase asks for the Hermes password once more before it deletes the account.");
            let password = rpassword::prompt_password("Hermes password: ").context("could not read the password")?;
            let tokens = rt.block_on(cloud.auth().sign_in(&config::base_address(account), &password))?;
            rt.block_on(cloud.auth().delete_account(&tokens.id_token))?;
        }
        Err(error) => return Err(error.context("the data was deleted, but not the account itself")),
    }
    secrets::remove(&secrets::firebase_entry_for(account)?)?;
    let promoted = settings.forget_account(account);
    save(settings, path)?;
    println!("Deleted the Hermes account of {account} and its sign-in on this computer.");
    if let Some(path) = path {
        println!("The messages already on this computer are kept, in {}.", path.with_file_name(history::HISTORY_FILE).display());
    }
    match promoted {
        Some(other) => println!("{other} is now your default account."),
        None if settings.account.is_none() => {
            println!("No default account is set now; `hermes setup <address> --default` sets one.")
        }
        None => {}
    }
    if carrier.gmail.is_some() {
        println!(
            "The Gmail app password saved for {account} is kept; `hermes remove {account}` deletes it from this \
             computer, and your Google Account can revoke it."
        );
    }
    Ok(())
}

/// Asks a yes-or-no question; anything but `y` or `yes` is no.
fn confirm(question: &str) -> Result<bool> {
    print!("{question} [y/N]: ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Waits for Enter. Returns `false` at end of input.
fn wait_for_enter() -> Result<bool> {
    let mut line = String::new();
    Ok(std::io::stdin().lock().read_line(&mut line)? > 0)
}

/// Builds the outgoing mail for `body` from `account` to `recipients`.
fn outgoing_message(account: &str, settings: &Settings, recipients: &contacts::Recipients, body: &str) -> OutgoingMessage {
    OutgoingMessage {
        from: account.to_owned(),
        from_name: settings.own_name().map(str::to_owned),
        to: recipients.addresses.clone(),
        group: recipients.group.clone(),
        body: body.to_owned(),
        message_id: message::new_message_id(account),
        in_reply_to: None,
        date: unix_now(),
        kind: message::Kind::Chat,
        key: None,
        plain: false,
    }
}

/// Sends `body` from `account` to the recipients named in `to`, encrypted
/// unless `plain` is set.
async fn send(account: &str, settings: &Settings, to: &str, body: &str, plain: bool) -> Result<()> {
    if body.trim().is_empty() {
        bail!("the message is empty; nothing was sent");
    }
    let recipients = contacts::resolve_recipients(settings, to)?;
    let outgoing = OutgoingMessage { plain, ..outgoing_message(account, settings, &recipients, body) };
    let delivery = Carrier::open(account, settings)?.send(&outgoing).await?;
    let sent = if plain { "Sent, not encrypted," } else { "Sent" };
    match &recipients.group {
        Some(group) => println!("{sent} to group {group} ({}).", delivery_summary(&delivery)),
        None => println!("{sent} to {}.", delivery_summary(&delivery)),
    }
    Ok(())
}

/// The address `friend`, a nickname or an address, stands for.
fn one_person(settings: &Settings, friend: &str, shown_names: &contacts::ShownNames) -> Result<String> {
    let recipients = contacts::resolve_recipients_with(settings, friend, shown_names)?;
    match recipients.addresses.as_slice() {
        [address] if recipients.group.is_none() => Ok(config::base_address(address)),
        _ => bail!("keys are compared with one person at a time; {friend} is not one friend or address"),
    }
}

/// The lines that show a safety number, and what to make of it.
fn safety_lines(friend: &str, address: &str, safety: &carrier::Safety) -> Vec<String> {
    let groups: Vec<&str> = safety.number.split(' ').collect();
    let mut lines = vec![format!("Safety number for you and {friend} ({address}):")];
    lines.extend(groups.chunks(4).map(|groups| format!("    {}", groups.join(" "))));
    if safety.changed {
        lines.push(format!(
            "THE KEY OF {friend} HAS CHANGED. They may have set up Hermes again, or somebody may be trying to read along."
        ));
    }
    lines.push(if safety.checked {
        "You have confirmed this number before.".to_owned()
    } else {
        format!(
            "Compare it with {friend} on a call or in person, not over Hermes. If both of you see the same number, \
             nobody else can read your messages."
        )
    });
    lines
}

/// Shows the safety number for a friend and asks whether it matches.
async fn verify(account: &str, settings: &Settings, friend: &str) -> Result<()> {
    let address = one_person(settings, friend, &contacts::ShownNames::default())?;
    let carrier = Carrier::open(account, settings)?;
    let safety = carrier.safety(&address).await?;
    safety_lines(friend, &address, &safety).iter().for_each(|line| println!("{line}"));
    if safety.checked {
        return Ok(());
    }
    if !confirm("Is the number the same on their side?")? {
        println!("Not confirmed.");
        return Ok(());
    }
    let opened = carrier.confirm(&address, &safety.keys).await?;
    println!("Confirmed. Hermes tells you if the key of {friend} ever changes.");
    print_opened(&opened, settings, account);
    Ok(())
}

/// Prints messages that could not be opened when they arrived.
fn print_opened(opened: &[message::ChatMessage], settings: &Settings, account: &str) {
    for message in opened.iter().filter(|message| watch::shown_in_inbox(message, settings, account)) {
        println!("{}", view::inbox_line_styled(message, settings, account, Style::detect()));
    }
}

/// Prints the key of the message history on this computer, for a backup.
fn export_history_key() -> Result<()> {
    let Some(key) = HistoryKey::load(&secrets::history_entry()?)? else {
        bail!("there is no history key on this computer yet; Hermes makes one when it first opens the message history");
    };
    eprintln!(
        "This is the key of the message history on this computer. Anyone who has it and a copy of {} can read your \
         messages; without it nobody can, not even you. Keep it somewhere safe, away from copies of that file. \
         `hermes key import --history` takes it back.",
        history::HISTORY_FILE
    );
    println!("{}", *key.to_text());
    Ok(())
}

/// Saves a history key printed by [`export_history_key`], if it opens the
/// history that is here.
fn import_history_key(settings: Option<&Path>) -> Result<()> {
    let Some(settings) = settings else {
        bail!("no user configuration folder found, so there is no message history");
    };
    let text = rpassword::prompt_password("Key from `hermes key export --history` (not shown): ");
    let text = zeroize::Zeroizing::new(text.context("could not read the key")?);
    let key = HistoryKey::from_text(&text)?;
    history::import_key(&settings.with_file_name(history::HISTORY_FILE), &secrets::history_entry()?, &key)?;
    println!("The history key is saved in the system keyring.");
    Ok(())
}

/// Prints, imports or replaces the encryption key of `account`.
async fn key(account: &str, settings: &Settings, action: &KeyAction) -> Result<()> {
    let carrier = Carrier::open(account, settings)?;
    match action {
        KeyAction::Export { .. } => {
            let identity = carrier.identity().await?;
            eprintln!(
                "This is the secret key of {account}. Anyone who has it can read your messages and write in your name, \
                 so do not send it to anyone. On your other computer, run `hermes key import` and paste it."
            );
            println!("{}", *identity.to_text());
        }
        KeyAction::Import { .. } => {
            let text = rpassword::prompt_password("Key from `hermes key export` (not shown): ");
            let text = zeroize::Zeroizing::new(text.context("could not read the key")?);
            let opened = carrier.import_keys(&seal::Identity::from_text(&text)?).await?;
            println!("The key is saved in the system keyring. This computer now reads and sends as {account}.");
            print_opened(&opened, settings, account);
        }
        KeyAction::Reset => {
            println!(
                "This makes a new key for {account}. Messages on their way to you can then not be opened, your other \
                 computers need the new key, and friends are told that your key changed and should compare numbers again."
            );
            if !confirm("Make a new key?")? {
                bail!("not confirmed; the key stays as it was");
            }
            carrier.reset_keys().await?;
            println!("{account} has a new key. Compare numbers with your friends again: `hermes verify <friend>`.");
        }
    }
    Ok(())
}

/// Makes sure friends can encrypt to this account, or says why they cannot.
async fn warn_unless_ready(carrier: &Carrier) {
    if let Err(error) = carrier.identity().await {
        eprintln!("warning: you cannot send or read encrypted messages here yet: {error:#}");
    }
}

/// Prints up to `limit` of the most recent chat messages for `account`, oldest first.
///
/// Only mail from saved friends is listed (Hermes mail, and replies written
/// in a mail app), plus the user's own chat mail. Chat requests found among
/// the recent mail are counted at the end.
async fn inbox(account: &str, settings: &Settings, limit: usize) -> Result<()> {
    let criteria = watch::chat_criteria(&contacts::friend_addresses(settings));
    let carrier = Carrier::open(account, settings)?;
    warn_unless_ready(&carrier).await;
    let found = carrier.recent(limit, &criteria).await?;
    let pending = carrier.requests_among(&found, settings, account)?;
    let messages: Vec<_> = found
        .into_iter()
        .filter(|message| watch::shown_in_inbox(message, settings, account))
        .collect();
    if messages.is_empty() {
        println!("No Hermes messages yet.");
    }
    let style = Style::detect();
    for message in &messages {
        println!("{}", view::inbox_line_styled(message, settings, account, style));
    }
    match pending.len() {
        0 => {}
        1 => println!("1 chat request is waiting; `hermes requests` shows it."),
        count => println!("{count} chat requests are waiting; `hermes requests` shows them."),
    }
    Ok(())
}

/// Prints new chat messages as they arrive and sends lines typed in the same
/// window, until `/quit` or Ctrl+C.
///
/// Only messages from saved friends are shown; an invitation from anyone else
/// is shown once as a chat request, answered with `/accept` or `/ignore`.
/// `bell` rings the terminal bell after each message or request shown. When
/// standard input is not a terminal, typed input is not read and the window
/// only watches. `old_all_flag` reports a `--all` from earlier versions,
/// which no longer has an effect.
///
/// Everything the window prints goes through one [`console::Console`], so a
/// message that arrives while a line is being typed appears above it and the
/// typed text is redrawn intact below.
///
/// The watcher and the typed-line handler share one copy of the settings, so
/// a friend added with `/add` counts for the incoming filter and as a send
/// target straight away. Both run on this thread and never hold a borrow
/// across an `.await`, so the `RefCell` borrows cannot overlap.
async fn watch(
    account: &str,
    settings: &Settings,
    path: Option<&Path>,
    bell: bool,
    old_all_flag: bool,
) -> Result<()> {
    let carrier = Carrier::open(account, settings)?;
    warn_unless_ready(&carrier).await;
    // First, while friends' invitations are still there to be read: accepting
    // them below answers those.
    carrier.collect().await;
    // Friends who joined Hermes on Firebase after being saved are accepted
    // there now, so their messages are let in.
    if let Err(error) = carrier.sync_contacts(settings).await {
        eprintln!("warning: could not update your accepted friends on Hermes: {error:#}");
    }
    if old_all_flag {
        println!("--all no longer has an effect: chat requests from people you have not accepted appear here anyway.");
    }
    if settings.friends.is_empty() {
        println!("No friends saved yet; add one with /add, or accept a chat request when one arrives.");
    }
    let settings = RefCell::new(settings.clone());
    // Requests shown in this window, so each is shown once and /accept can
    // use the name it carried.
    let requests: RefCell<Vec<invite::Request>> = RefCell::new(Vec::new());
    // Names shown on friends' messages, so a reply can use the name on screen.
    let shown_names: RefCell<contacts::ShownNames> = RefCell::new(contacts::ShownNames::default());
    // Who `/r` answers: the people of the last message shown.
    let reply_to: RefCell<Option<String>> = RefCell::new(None);

    let style = Style::detect();
    let interactive = std::io::stdin().is_terminal();
    let (lines_tx, mut lines_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let console = if interactive { console::start_input(lines_tx) } else { console::Console::plain() };
    console.line(&style.heading("HERMES"));
    if interactive {
        console.line(&style.muted("Type `<nickname> <message>` to send; /help lists the commands."));
    }
    let window = Window {
        carrier: &carrier,
        account,
        settings: &settings,
        requests: &requests,
        shown_names: &shown_names,
        reply_to: &reply_to,
        path,
        console: &console,
        style,
    };
    let (position, earlier) = earlier(&window, interactive)?;
    earlier.iter().for_each(|line| console.line(line));
    // Each route (Firebase, Gmail) reports its own first connection.
    let mut connected: Vec<String> = Vec::new();
    let mut on_event = |event: watch::WatchEvent<'_>| match event {
        watch::WatchEvent::Connected { folder } => {
            if connected.iter().any(|known| known == folder) {
                console.line(&style.muted(&format!("Reconnected to {folder}.")));
            } else {
                let stop = if interactive { "/quit or Ctrl+C" } else { "Ctrl+C" };
                console.line(&style.muted(&format!("Watching {folder} for new messages from your friends. {stop} stops.")));
                connected.push(folder.to_owned());
            }
        }
        watch::WatchEvent::Message(message) => {
            let settings = settings.borrow();
            if watch::should_show(message, &settings, account) {
                window.remember(message, &settings);
                let line = view::inbox_line_styled(message, &settings, account, style);
                console.line(&watch::notification(&line, bell));
            } else if let Some(request) =
                invite::pending_requests(std::slice::from_ref(message), &settings, account).pop()
            {
                let mut seen = requests.borrow_mut();
                if !seen.iter().any(|known| known.address == request.address) {
                    console.line(&watch::notification(&invite::request_line(&request, interactive), bell));
                    seen.push(request);
                }
            }
        }
        watch::WatchEvent::Notice(text) => console.error(&view::clean(&text)),
        watch::WatchEvent::Disconnected { error, retry_in } => {
            console.error(&format!(
                "Connection lost: {}. Reconnecting in {} s.",
                view::clean(&error),
                retry_in.as_secs()
            ));
        }
    };

    // Both run on this thread: while a message is being sent, incoming mail
    // keeps being watched, and the other way round. Whichever finishes first
    // (Ctrl+C or a fatal error in the watcher, /quit or end of input in the
    // chat) ends the command.
    // Rebuilt before every search, so a friend added with /add is searched for
    // (including their replies from a mail app) without reconnecting.
    let criteria = || watch::chat_criteria(&contacts::friend_addresses(&settings.borrow()));
    tokio::select! {
        watched = carrier.watch(&criteria, position, &mut on_event) => watched?,
        chatted = chat_input(&window, &mut lines_rx), if interactive => chatted,
    }
    console.line(&style.muted("Stopped watching."));
    Ok(())
}

/// What the typed-line handler of the watch window works with.
struct Window<'a> {
    carrier: &'a Carrier,
    account: &'a str,
    /// Shared with the watcher; see [`watch`] for how the borrows are kept apart.
    settings: &'a RefCell<Settings>,
    /// Chat requests shown in this window.
    requests: &'a RefCell<Vec<invite::Request>>,
    /// Names shown on friends' messages in this window.
    shown_names: &'a RefCell<contacts::ShownNames>,
    /// Who `/r` answers, once a message has been shown.
    reply_to: &'a RefCell<Option<String>>,
    path: Option<&'a Path>,
    console: &'a console::Console,
    style: Style,
}

impl Window<'_> {
    /// Notes the name and the people of a friend's message that is shown, for
    /// answering by that name and with `/r`.
    fn remember(&self, message: &message::ChatMessage, settings: &Settings) {
        if let Some(name) = &message.from_name {
            self.shown_names.borrow_mut().record(&view::clean_name(name), &message.from);
        }
        *self.reply_to.borrow_mut() = Some(watch::reply_target(message, settings, self.account));
    }
}

/// The lines a window opens with, from the history: the latest messages and
/// the chat requests that wait for an answer. Also returns where the history
/// ended, so that watching goes on from there.
fn earlier(window: &Window<'_>, interactive: bool) -> Result<(i64, Vec<String>)> {
    let Window { account, style, .. } = *window;
    let Some(cloud) = &window.carrier.cloud else { return Ok((0, Vec::new())) };
    // The position is taken first: a message that arrives in between is then
    // shown twice at worst, and never missed.
    let position = cloud.position()?;
    let settings = window.settings.borrow();
    let mut lines = Vec::new();
    for message in &cloud.recent(EARLIER_SHOWN)? {
        if watch::shown_in_inbox(message, &settings, account) {
            lines.push(view::inbox_line_styled(message, &settings, account, style));
        }
        if watch::should_show(message, &settings, account) {
            window.remember(message, &settings);
        }
    }
    for request in invite::pending_requests(&cloud.invitations(EARLIER_SHOWN)?, &settings, account) {
        lines.push(invite::request_line(&request, interactive));
        window.requests.borrow_mut().push(request);
    }
    Ok((position, lines))
}

/// Handles lines typed into the watch window until `/quit` or end of input.
///
/// Problems with a single line, such as an unknown nickname, an invalid
/// friend or a failed send, are printed and do not stop the window.
async fn chat_input(window: &Window<'_>, lines: &mut tokio::sync::mpsc::UnboundedReceiver<String>) {
    let Window { account, settings, requests, shown_names, reply_to, path, console, .. } = *window;
    let mut target: Option<String> = None;
    // Whose safety number was shown last, and for which keys, so that only
    // what the user has seen can be confirmed.
    let mut compared: Option<(String, seal::PublicKeys)> = None;
    while let Some(line) = lines.recv().await {
        let input = match chat::parse_line(&line, target.as_deref()) {
            // /r is a send to the people of the last message shown.
            chat::Input::Reply(body) => match reply_to.borrow().clone() {
                Some(to) => chat::Input::Send { to, body },
                None => chat::Input::Problem("Nobody has written in this window yet, so /r has no one to answer.".to_owned()),
            },
            input => input,
        };
        match input {
            chat::Input::Nothing => {}
            chat::Input::Help => console.lines(chat::help_lines()),
            chat::Input::Quit => return,
            chat::Input::ClearTarget => {
                target = None;
                console.line("No default recipient; start each line with a nickname, group or address.");
            }
            chat::Input::SetTarget(spec) => match contacts::resolve_recipients_with(
                &settings.borrow(),
                &spec,
                &shown_names.borrow(),
            ) {
                Ok(_) => {
                    console.line(&format!(
                        "Lines now go to {spec}; /to alone clears it, @<nickname> sends elsewhere once."
                    ));
                    target = Some(spec);
                }
                Err(error) => console.error(&format!("error: {error:#}")),
            },
            chat::Input::AddFriend { nickname, address } => {
                if let Err(error) = refuse_own_address(&address, account) {
                    console.error(&format!("error: {error:#}"));
                    continue;
                }
                let new_address = contacts::nickname_for(&settings.borrow(), &address).is_none();
                match save_friend(&mut settings.borrow_mut(), &nickname, &address, path) {
                    Ok(line) => console.line(&line),
                    Err(error) => {
                        console.error(&format!("error: {error:#}"));
                        continue;
                    }
                }
                if new_address {
                    send_notice(window, &address, message::Kind::Invite).await;
                }
            }
            chat::Input::Accept { address, nickname } => {
                let sender = config::base_address(&address);
                let known_name = requests
                    .borrow()
                    .iter()
                    .find(|request| request.address == sender)
                    .and_then(|request| request.name.clone());
                let saved = save_acceptance(
                    &mut settings.borrow_mut(),
                    &address,
                    nickname.as_deref(),
                    known_name.as_deref(),
                    path,
                );
                match saved {
                    Ok(line) => console.line(&line),
                    Err(error) => {
                        console.error(&format!("error: {error:#}"));
                        continue;
                    }
                }
                requests.borrow_mut().retain(|request| request.address != sender);
                send_notice(window, &address, message::Kind::Accept).await;
            }
            chat::Input::Ignore(address) => match save_ignored(&mut settings.borrow_mut(), &address, path) {
                Ok(line) => {
                    let sender = config::base_address(&address);
                    requests.borrow_mut().retain(|request| request.address != sender);
                    console.line(&line);
                }
                Err(error) => console.error(&format!("error: {error:#}")),
            },
            chat::Input::SetGroup { name, members } => {
                match save_group(&mut settings.borrow_mut(), &name, &members, path) {
                    Ok(line) => console.line(&line),
                    Err(error) => console.error(&format!("error: {error:#}")),
                }
            }
            chat::Input::ListFriends => console.lines(view::friends_listing(&settings.borrow())),
            chat::Input::Send { to, body } => send_line(window, &to, &body, false).await,
            chat::Input::SendPlain { to, body } => send_line(window, &to, &body, true).await,
            chat::Input::Verify { friend, confirmed } => {
                let shown = compared.take();
                match verify_line(window, &friend, confirmed, shown).await {
                    Ok(now) => compared = now,
                    Err(error) => console.error(&format!("error: {error:#}")),
                }
            }
            chat::Input::Problem(message) => console.error(&message),
            chat::Input::Reply(_) => unreachable!("turned into a send above"),
        }
    }
}

/// Sends a typed message and shows it in the window, or why it was not sent.
async fn send_line(window: &Window<'_>, to: &str, body: &str, plain: bool) {
    let Window { carrier, account, settings, shown_names, console, style, .. } = *window;
    // Resolve and build under a short borrow; the send itself awaits without
    // holding it, so the watcher can read the settings meanwhile.
    let prepared = {
        let settings = settings.borrow();
        contacts::resolve_recipients_with(&settings, to, &shown_names.borrow())
            .map(|recipients| (outgoing_message(account, &settings, &recipients, body), recipients))
    };
    let sent = match prepared {
        Ok((outgoing, recipients)) => {
            let outgoing = OutgoingMessage { plain, ..outgoing };
            carrier.send(&outgoing).await.map(|_| (outgoing.date, recipients))
        }
        Err(error) => Err(error),
    };
    match sent {
        Ok((date, recipients)) => {
            let date = mail_parser::DateTime::from_timestamp(date).to_rfc3339();
            let (group, addresses) = (recipients.group.as_deref(), &recipients.addresses);
            let line = view::sent_line_styled(&settings.borrow(), addresses, group, body, &date, style);
            console.line(&if plain { view::not_encrypted(&line, style) } else { line });
        }
        Err(error) => console.error(&format!("error: {error:#}")),
    }
}

/// Shows the safety number for `friend` in the window, or confirms the one
/// that was `shown`. Returns what is shown now.
async fn verify_line(
    window: &Window<'_>,
    friend: &str,
    confirmed: bool,
    shown: Option<(String, seal::PublicKeys)>,
) -> Result<Option<(String, seal::PublicKeys)>> {
    let Window { carrier, account, settings, shown_names, console, style, .. } = *window;
    let address = one_person(&settings.borrow(), friend, &shown_names.borrow())?;
    if confirmed {
        let Some((_, keys)) = shown.filter(|(shown, _)| *shown == address) else {
            bail!("look at the number first, with /verify {friend}");
        };
        let opened = carrier.confirm(&address, &keys).await?;
        console.line(&format!("Confirmed. Hermes tells you if the key of {friend} ever changes."));
        let settings = settings.borrow();
        for message in opened.iter().filter(|message| watch::should_show(message, &settings, account)) {
            console.line(&view::inbox_line_styled(message, &settings, account, style));
        }
        return Ok(None);
    }
    let safety = carrier.safety(&address).await?;
    console.lines(safety_lines(friend, &address, &safety));
    if safety.checked {
        return Ok(None);
    }
    console.line(&format!("If it is the same on their side, type /verify {friend} yes."));
    Ok(Some((address, safety.keys)))
}

/// Sends an invitation or acceptance to `address` from the watch window and
/// reports the outcome there. The settings are borrowed only to build the
/// mail, not while it is sent.
async fn send_notice(window: &Window<'_>, address: &str, kind: message::Kind) {
    let Window { carrier, account, settings, console, .. } = *window;
    let outgoing = match notice(account, &settings.borrow(), address, kind) {
        Ok(outgoing) => outgoing,
        Err(error) => return console.error(&format!("error: {error:#}")),
    };
    let sent = async {
        // Accepting them first lets their answer reach a Firebase inbox.
        carrier.accept_contact(address).await?;
        carrier.send(&outgoing).await
    };
    match sent.await {
        Ok(_) if kind == message::Kind::Accept => console.line("Sent an acceptance, so the chat opens on their side too."),
        Ok(delivery) => console.line(&format!("Sent an invitation to {}.", delivery_summary(&delivery))),
        Err(error) => {
            let what = if kind == message::Kind::Accept { "acceptance" } else { "invitation" };
            console.error(&format!("error: the friend was saved, but the {what} could not be sent: {error:#}"));
        }
    }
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
    use std::cell::RefCell;

    use super::{
        Removal, Window, chat_input, earlier, notice, outgoing_message, refuse_own_address, removal_summary, remove,
        safety_lines, save_acceptance, save_friend, save_group, save_ignored, send, verify_line,
    };
    use crate::carrier::{Carrier, Safety};
    use crate::cloud::tests::{cloud, cloud_of, database, published, run};
    use crate::config::Settings;
    use crate::message::{self, ChatMessage};
    use crate::seal::{self, tests::identity};
    use crate::style::Style;
    use crate::testing::{FakeFirebase, Reply};
    use crate::{chat, console, contacts, view, watch};

    /// Returns a settings-file path inside a fresh temporary folder.
    fn temp_config(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("hermes-test-main-{name}-{}-{nanos}", std::process::id()))
            .join("config.toml")
    }

    fn message_from(address: &str) -> ChatMessage {
        ChatMessage {
            from: address.into(),
            from_name: None,
            to: vec!["alice+hermes@example.com".into()],
            group: None,
            body: "hi".into(),
            message_id: None,
            in_reply_to: None,
            date: None,
            hermes: true,
            kind: message::Kind::Chat,
            key: None,
            protection: None,
            sender_unverified: false,
        }
    }

    #[test]
    fn added_friend_counts_at_once_and_is_saved() {
        let path = temp_config("add");
        let mut settings = Settings::default();
        assert!(!watch::should_show(&message_from("erin@example.com"), &settings, "alice@example.com"));

        let line = save_friend(&mut settings, "Erin", "erin@example.com", Some(&path)).unwrap();
        assert_eq!(line, "Added friend erin (erin@example.com).");
        assert!(
            watch::should_show(&message_from("erin@example.com"), &settings, "alice@example.com"),
            "incoming filter"
        );
        assert_eq!(contacts::friend_addresses(&settings), vec!["erin@example.com".to_owned()], "searched for plain replies");
        assert_eq!(
            contacts::resolve_recipients(&settings, "erin").unwrap().addresses,
            vec!["erin+hermes@example.com".to_owned()],
            "send target"
        );
        assert_eq!(Settings::load(&path).unwrap(), settings, "written to the settings file");

        let line = save_friend(&mut settings, "erin", "erin.k@example.com", Some(&path)).unwrap();
        assert_eq!(line, "Updated friend erin (erin.k@example.com).");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn accepted_request_is_saved_and_shown_at_once() {
        let path = temp_config("accept");
        let mut settings = Settings::default();
        settings.ignored.insert("erin@example.com".into());
        let line = save_acceptance(&mut settings, "Erin+hermes@example.com", None, Some("Erin"), Some(&path)).unwrap();
        assert_eq!(line, "Accepted erin@example.com; saved as friend erin.");
        assert!(watch::should_show(&message_from("erin@example.com"), &settings, "alice@example.com"));
        assert_eq!(Settings::load(&path).unwrap(), settings, "written to the settings file");

        assert!(save_acceptance(&mut settings, "erin@example.com", None, None, Some(&path)).is_err(), "already a friend");
        assert_eq!(Settings::load(&path).unwrap(), settings);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn ignored_address_is_saved_once() {
        let path = temp_config("ignore");
        let mut settings = Settings::default();
        assert_eq!(
            save_ignored(&mut settings, "Mallory@example.com", Some(&path)).unwrap(),
            "Requests from mallory@example.com are now hidden."
        );
        assert_eq!(Settings::load(&path).unwrap(), settings);
        assert_eq!(
            save_ignored(&mut settings, "mallory@example.com", Some(&path)).unwrap(),
            "Requests from mallory@example.com were already hidden."
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn notices_go_to_the_plus_address_with_their_kind() {
        let settings = Settings { name: Some("Alice".into()), ..Settings::default() };
        let invitation = notice("alice@example.com", &settings, "bob@example.com", message::Kind::Invite).unwrap();
        assert_eq!(invitation.to, vec!["bob+hermes@example.com".to_owned()]);
        assert_eq!(invitation.kind, message::Kind::Invite);
        assert!(invitation.body.contains("hermes accept alice@example.com"), "{}", invitation.body);
        let parsed = message::parse(&message::build(&invitation).unwrap()).unwrap();
        assert_eq!(parsed.kind, message::Kind::Invite);

        let acceptance = notice("alice@example.com", &settings, "bob@example.com", message::Kind::Accept).unwrap();
        assert_eq!(acceptance.kind, message::Kind::Accept);
        assert!(acceptance.body.starts_with("Alice accepted"), "{}", acceptance.body);
    }

    #[test]
    fn invalid_friend_changes_nothing() {
        let path = temp_config("invalid");
        let mut settings = Settings::default();
        assert!(save_friend(&mut settings, "erin", "not-an-address", Some(&path)).is_err());
        assert!(save_friend(&mut settings, "two words", "erin@example.com", Some(&path)).is_err());
        assert_eq!(settings, Settings::default());
        assert!(!path.exists());
    }

    /// Settings with friends erin and bob, saved to `path`.
    fn two_friends(path: &std::path::Path) -> Settings {
        let mut settings = Settings::default();
        save_friend(&mut settings, "erin", "erin@example.com", Some(path)).unwrap();
        save_friend(&mut settings, "bob", "bob@example.com", Some(path)).unwrap();
        settings
    }

    #[test]
    fn added_group_counts_at_once_and_is_saved() {
        let path = temp_config("group");
        let mut settings = two_friends(&path);

        let line = save_group(&mut settings, "Gang", "erin,bob", Some(&path)).unwrap();
        assert_eq!(line, "Saved group gang: erin, bob.");
        let recipients = contacts::resolve_recipients(&settings, "gang").unwrap();
        assert_eq!(recipients.group.as_deref(), Some("gang"), "send target");
        assert_eq!(Settings::load(&path).unwrap(), settings, "written to the settings file");
        assert!(view::friends_listing(&settings).iter().any(|line| line.contains("gang") && line.contains("erin, bob")));

        let line = save_group(&mut settings, "gang", "erin", Some(&path)).unwrap();
        assert_eq!(line, "Updated group gang: erin.");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn invalid_group_changes_nothing() {
        let path = temp_config("group-invalid");
        let mut settings = two_friends(&path);
        let before = settings.clone();
        let error = save_group(&mut settings, "gang", "erin,dave", Some(&path)).unwrap_err().to_string();
        assert!(error.contains("dave"), "unexpected error: {error}");
        assert!(save_group(&mut settings, "erin", "bob", Some(&path)).is_err(), "name taken by a friend");
        assert!(save_group(&mut settings, "gang", "erin", None).is_err(), "nowhere to save");
        assert_eq!(settings, before);
        assert_eq!(Settings::load(&path).unwrap(), before);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn group_line_in_the_window_sends_one_mail_to_everyone() {
        let path = temp_config("group-send");
        let mut settings = two_friends(&path);
        save_group(&mut settings, "gang", "erin,bob", Some(&path)).unwrap();

        for (line, target) in [("gang movie tonight?", None), ("movie tonight?", Some("gang")), ("@gang movie tonight?", Some("erin"))] {
            let chat::Input::Send { to, body } = chat::parse_line(line, target) else { panic!("{line:?} should send") };
            let recipients = contacts::resolve_recipients(&settings, &to).unwrap();
            let outgoing = outgoing_message("alice@example.com", &settings, &recipients, &body);
            assert_eq!(outgoing.to, vec!["erin+hermes@example.com".to_owned(), "bob+hermes@example.com".to_owned()]);

            let raw = message::build(&outgoing).unwrap();
            assert!(String::from_utf8_lossy(&raw).contains("X-Hermes-Group: gang\r\n"), "{line:?}: group header");
            // As delivered: Gmail adds its check of the sender on top.
            let delivered = [&b"Authentication-Results: mx.google.com; dmarc=pass header.from=example.com\r\n"[..], &raw].concat();
            let received = message::parse(&delivered).unwrap();
            assert_eq!(received.to, outgoing.to, "{line:?}: everyone in To");
            assert_eq!(
                view::inbox_line(&received, &settings, "erin@example.com"),
                format!("[{}] alice@example.com (group gang): movie tonight?", received.date.clone().unwrap()),
                "{line:?}: shown with the group name"
            );
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn unsaved_friend_is_not_kept_in_memory() {
        let mut settings = Settings::default();
        let error = save_friend(&mut settings, "erin", "erin@example.com", None).unwrap_err().to_string();
        assert!(error.contains("no user configuration folder"), "unexpected error: {error}");
        assert_eq!(settings, Settings::default());
    }

    #[test]
    fn summary_reports_password_and_default_removed() {
        let lines = removal_summary("alice@example.com", Removal { app_password: true, firebase_sign_in: false, default_account: true });
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("Removed the saved app password for alice@example.com"));
        assert!(lines[1].contains("no longer the default account"));
    }

    #[test]
    fn summary_reports_password_only() {
        let lines = removal_summary("alice@example.com", Removal { app_password: true, firebase_sign_in: false, default_account: false });
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("Removed the saved app password"));
    }

    #[test]
    fn summary_reports_default_only() {
        let lines = removal_summary("alice@example.com", Removal { app_password: false, firebase_sign_in: false, default_account: true });
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("no longer the default account"));
    }

    #[test]
    fn summary_reports_the_firebase_sign_in() {
        let lines = removal_summary("alice@example.com", Removal { app_password: false, firebase_sign_in: true, default_account: false });
        assert_eq!(lines, vec!["Removed the saved Hermes sign-in for alice@example.com from the system keyring.".to_owned()]);
    }

    #[test]
    fn summary_says_plainly_when_nothing_was_saved() {
        assert_eq!(
            removal_summary("bob@example.com", Removal { app_password: false, firebase_sign_in: false, default_account: false }),
            vec!["Nothing was saved for bob@example.com; no changes made.".to_owned()]
        );
    }

    /// Runs `lines` through the chat window's handler for alice, against
    /// `server`, and returns the settings and default reply afterwards.
    /// Her keys are 1, and everyone else's are 2.
    async fn type_lines(server: &FakeFirebase, settings: Settings, path: &std::path::Path, lines: &[&str]) -> Settings {
        let carrier = Carrier { cloud: Some(cloud_of(server, "alice@example.com", 1)), gmail: None };
        let settings = RefCell::new(settings);
        let (requests, shown_names) = (RefCell::default(), RefCell::default());
        let reply_to = RefCell::new(None);
        let console = console::Console::plain();
        let window = Window {
            carrier: &carrier,
            account: "alice@example.com",
            settings: &settings,
            requests: &requests,
            shown_names: &shown_names,
            reply_to: &reply_to,
            path: Some(path),
            console: &console,
            style: Style::PLAIN,
        };
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        for line in lines {
            sender.send(line.to_string()).unwrap();
        }
        drop(sender);
        chat_input(&window, &mut receiver).await;
        settings.into_inner()
    }

    /// The texts of the messages the server was asked to store, in order,
    /// opened with the keys of their recipient.
    fn stored(server: &FakeFirebase) -> Vec<String> {
        let writes = server.database_requests().into_iter().filter(|request| request.method == "PATCH");
        writes
            .map(|write| {
                let update: serde_json::Value = serde_json::from_str(&write.body).unwrap();
                let (path, message) = update.as_object().unwrap().iter().next().unwrap();
                let to: Vec<String> = serde_json::from_value(message["to"].clone()).unwrap();
                let bound = crate::cloud::sealed_id("u1", path.rsplit('/').next().unwrap());
                let context = seal::Context { id: &bound, from: "alice@example.com", to: &to };
                let body = message["body"].as_str().unwrap();
                if !seal::is_sealed(body) {
                    return format!("readable: {body}");
                }
                seal::open(&identity(2), identity(1).public(), &context, body).unwrap().body
            })
            .collect()
    }

    /// Everyone but alice (`u1`) is `u2` in this directory.
    fn everyone(request: &crate::testing::Request) -> Reply {
        match request.path() {
            "/keys/u1.json" => Reply::ok(published(1)),
            "/keys/u2.json" => Reply::ok(published(2)),
            _ => Reply::ok("\"u2\""),
        }
    }

    #[test]
    fn a_number_is_confirmed_only_after_it_was_shown() {
        let path = temp_config("verify");
        let settings = two_friends(&path);
        run(async {
            let server = database(everyone).await;
            let carrier = Carrier { cloud: Some(cloud_of(&server, "alice@example.com", 1)), gmail: None };
            let (settings, console) = (RefCell::new(settings), console::Console::plain());
            let (requests, shown_names, reply_to) = (RefCell::default(), RefCell::default(), RefCell::default());
            let window = Window {
                carrier: &carrier,
                account: "alice@example.com",
                settings: &settings,
                requests: &requests,
                shown_names: &shown_names,
                reply_to: &reply_to,
                path: None,
                console: &console,
                style: Style::PLAIN,
            };
            assert!(verify_line(&window, "bob", true, None).await.is_err());
            let shown = verify_line(&window, "bob", false, None).await.unwrap();
            assert_eq!(shown.as_ref().unwrap().0, "bob@example.com");
            assert!(verify_line(&window, "erin", true, shown.clone()).await.is_err(), "shown for somebody else");
            assert!(!carrier.safety("bob@example.com").await.unwrap().checked);
            assert_eq!(verify_line(&window, "bob", true, shown).await.unwrap(), None);
            assert!(carrier.safety("bob@example.com").await.unwrap().checked);
            assert!(verify_line(&window, "bob,erin", false, None).await.is_err(), "one at a time");
        });
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_changed_key_is_announced_loudly() {
        let number = seal::safety_number(("bruce@example.com", identity(1).public()), ("peter@example.com", identity(2).public()));
        let safety = Safety { number: number.clone(), keys: identity(2).public().clone(), checked: false, changed: true };
        let text = safety_lines("peter", "peter@example.com", &safety).join("\n");
        assert!(text.contains("HAS CHANGED") && text.contains("not over Hermes"), "{text}");
        assert!(text.contains(&number[..23]), "{text}");
        let safety = Safety { checked: true, changed: false, ..safety };
        let text = safety_lines("peter", "peter@example.com", &safety).join("\n");
        assert!(text.contains("confirmed this number before") && !text.contains("CHANGED"), "{text}");
    }

    #[test]
    fn bad_lines_do_not_stop_the_window_or_reach_anyone() {
        let path = temp_config("window");
        let settings = two_friends(&path);
        run(async {
            let server = database(everyone).await;
            let too_long = format!("bob {}", "x".repeat(4001));
            let lines = [
                "nobody hi", "/r too early", "/to nobody", "/group bob erin", "/add alice alice+x@example.com",
                "/add bob", "/ignore bob@example.com", "/accept bob@example.com", too_long.as_str(), "bob", "/nonsense",
                "/verify nobody", "/verify bob yes", "/plain bob", "bob still works", "/plain bob in the open", "/quit",
                "bob after quitting",
            ];
            let after = type_lines(&server, settings.clone(), &path, &lines).await;
            assert_eq!(stored(&server), vec!["still works", "readable: in the open"]);
            assert_eq!(after, settings, "nothing was saved");
        });
        assert_eq!(Settings::load(&path).unwrap(), settings);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_window_opens_with_the_history_and_waiting_requests() {
        run(async {
            let stored = |from: &str, name: &str, body: &str, kind: &str, at: i64| {
                serde_json::json!({ "from": from, "fromEmail": format!("{name}@example.com"), "fromName": name,
                    "to": ["alice@example.com"], "body": body, "sentAt": at, "kind": kind })
            };
            let server = database(move |request| match (request.method.as_str(), request.path()) {
                ("GET", "/inbox/u1.json") => Reply::ok(serde_json::json!({
                    "-Na": stored("u2", "bob", "missed you", "chat", 1000),
                    "-Nb": stored("u6", "mallory", "from a stranger", "chat", 2000),
                    "u7": stored("u7", "erin", "hello", "invite", 3000),
                })),
                _ => Reply::ok("null"),
            })
            .await;
            let carrier = Carrier { cloud: Some(cloud(&server)), gmail: None };
            carrier.collect().await;
            let mut friends = Settings::default();
            friends.friends.insert("bob".into(), "bob@example.com".into());
            let (settings, console) = (RefCell::new(friends), console::Console::plain());
            let (requests, shown_names, reply_to) = (RefCell::default(), RefCell::default(), RefCell::default());
            let window = Window {
                carrier: &carrier,
                account: "alice@example.com",
                settings: &settings,
                requests: &requests,
                shown_names: &shown_names,
                reply_to: &reply_to,
                path: None,
                console: &console,
                style: Style::PLAIN,
            };
            let (position, lines) = earlier(&window, true).unwrap();
            assert_eq!(lines.len(), 2, "{lines:?}");
            assert!(lines[0].ends_with("bob (not encrypted): missed you") && lines[1].contains("/accept erin@example.com"), "{lines:?}");
            assert_eq!(position, 3, "all three are in the history, so none is news");
            assert_eq!(reply_to.borrow().as_deref(), Some("bob@example.com"), "/r works at once");
            assert_eq!(requests.borrow().len(), 1, "not announced a second time");

            let only_mail = Carrier { cloud: None, gmail: None };
            assert_eq!(earlier(&Window { carrier: &only_mail, ..window }, true).unwrap(), (0, vec![]));
        });
    }

    #[test]
    fn a_failed_send_keeps_the_window_open() {
        let path = temp_config("window-fail");
        let settings = two_friends(&path);
        run(async {
            let writes = std::sync::atomic::AtomicUsize::new(0);
            let server = database(move |request| match request.method.as_str() {
                "PATCH" if writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 => {
                    Reply::Full(401, r#"{"error":"Permission denied"}"#.into())
                }
                _ => everyone(request),
            })
            .await;
            type_lines(&server, settings, &path, &["/to bob", "one", "two"]).await;
            assert_eq!(stored(&server), vec!["one", "two"], "the second is sent although the first was refused");
        });
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_empty_message_is_refused_before_anything_is_opened() {
        run(async {
            for body in ["", "  ", "\n\t"] {
                let sent = send("alice@example.com", &Settings::default(), "bob@example.com", body, false).await;
                let error = sent.unwrap_err();
                assert!(error.to_string().contains("empty"), "{error}");
            }
        });
    }

    #[test]
    fn removing_names_changes_only_what_was_named() {
        let path = temp_config("remove");
        let mut settings = two_friends(&path);
        save_group(&mut settings, "gang", "erin,bob", Some(&path)).unwrap();
        let before = settings.clone();
        for unknown in ["nobody", "bo"] {
            remove(unknown, &mut settings, Some(&path)).unwrap();
            assert_eq!(settings, before, "{unknown:?}");
        }
        for bad in ["two words", "", "bob,erin", "bob@"] {
            assert!(remove(bad, &mut settings, Some(&path)).is_err(), "{bad:?}");
            assert_eq!(settings, before, "{bad:?}");
        }
        assert_eq!(Settings::load(&path).unwrap(), before);
        remove(" BOB ", &mut settings, Some(&path)).unwrap();
        assert!(!settings.friends.contains_key("bob") && settings.friends.contains_key("erin"));
        assert_eq!(settings.groups["gang"], vec!["erin".to_owned()]);
        assert_eq!(Settings::load(&path).unwrap(), settings);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn your_own_address_is_refused_in_every_form() {
        for form in ["alice@example.com", "ALICE@Example.com", "alice+hermes@example.com", " alice@example.com "] {
            assert!(refuse_own_address(form, "alice@example.com").is_err(), "{form:?}");
        }
        assert!(refuse_own_address("alice@example.net", "alice@example.com").is_ok());
    }
}
