//! Hermes: terminal chat carried over ordinary email.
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
//! - `hermes remove <name or address>` (alias `rm`) removes a friend, a group,
//!   or an address's saved app password and default-account setting.

mod chat;
mod cli;
mod config;
mod console;
mod contacts;
mod firebase;
mod invite;
mod message;
mod secrets;
mod style;
mod transport;
mod view;
mod watch;

use std::cell::RefCell;
use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::Parser;

use crate::cli::{Cli, Command};
use crate::config::Settings;
use crate::message::OutgoingMessage;
use crate::style::Style;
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
    let mut settings = match &config_path {
        Some(path) => Settings::load(path)?,
        None => Settings::default(),
    };
    let path = config_path.as_deref();

    // Commands that manage saved data name everything they need, so they run
    // without a default account.
    match &cli.command {
        Command::Remove { target } => return remove(target, &mut settings, path),
        Command::Add { nickname, address, no_hello } => {
            // The invitation needs an account; without one the friend is still saved.
            let account = cli.resolve_account(settings.account.clone()).ok();
            return add(nickname, address, !*no_hello, account.as_deref(), &mut settings, path);
        }
        Command::Group { name, members } => return group(name, members, &mut settings, path),
        Command::Ignore { address } => return ignore(address, &mut settings, path),
        Command::Friends => {
            view::friends_listing(&settings).iter().for_each(|line| println!("{line}"));
            return Ok(());
        }
        _ => {}
    }

    let account = cli.resolve_account(settings.account.clone())?;
    match &cli.command {
        Command::Setup { name, .. } => setup(&account, name.as_deref(), &mut settings, path),
        Command::Send { to, message } => {
            runtime()?.block_on(send(&account, &settings, to, &Command::message_text(message)))
        }
        Command::Inbox { limit } => runtime()?.block_on(inbox(&account, &settings, *limit)),
        Command::Watch { quiet, all } => runtime()?.block_on(watch(&account, &settings, path, !*quiet, *all)),
        Command::Invite => {
            println!("Send this line to a friend. When they run it, you get their chat request:");
            println!("  {}", invite::invite_command(&settings, &account)?);
            Ok(())
        }
        Command::Requests { limit } => runtime()?.block_on(requests(&account, &settings, *limit)),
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
    let sent = secrets::entry_for(account)
        .and_then(|entry| secrets::load(&entry, account))
        .and_then(|password| runtime()?.block_on(GmailTransport::new(account, password).send(&outgoing)));
    sent.context("the friend was saved, but the invitation could not be sent")?;
    println!("Sent an invitation to {}.", outgoing.to.join(", "));
    Ok(())
}

/// Builds an invitation or acceptance from `account` to `address`.
fn notice(account: &str, settings: &Settings, address: &str, kind: message::Kind) -> Result<OutgoingMessage> {
    let recipients = contacts::Recipients { addresses: vec![config::plus_address(address.trim())?], group: None };
    let sender = settings.name.clone().unwrap_or_else(|| account.to_owned());
    let body = match kind {
        message::Kind::Accept => invite::accept_text(&sender),
        message::Kind::Invite | message::Kind::Chat => invite::invite_text(&sender, account),
    };
    Ok(OutgoingMessage { kind, ..outgoing_message(account, settings, &recipients, &body) })
}

/// IMAP search for invitations.
fn invitation_criteria() -> String {
    format!("HEADER {} invite", message::KIND_HEADER)
}

/// Lists chat requests for `hermes requests`.
async fn requests(account: &str, settings: &Settings, limit: usize) -> Result<()> {
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let invitations = GmailTransport::new(account, password).recent(limit, &invitation_criteria()).await?;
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
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let transport = GmailTransport::new(account, password);
    let known_name = match nickname {
        Some(_) => None,
        None => transport.recent(50, &invitation_criteria()).await.ok().and_then(|invitations| {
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
    transport.send(&outgoing).await.context("the friend was saved, but the acceptance could not be sent")?;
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

/// Removes a friend or group by name, or an account's saved app password and
/// default-account setting by address, then reports what was removed.
fn remove(target: &str, settings: &mut Settings, path: Option<&Path>) -> Result<()> {
    let target = target.trim();
    let lines = if target.contains('@') {
        config::validate_address(target)?;
        let removed_password = secrets::remove(&secrets::entry_for(target)?)?;
        let cleared_default = settings
            .account
            .as_deref()
            .is_some_and(|saved| saved.eq_ignore_ascii_case(target));
        if cleared_default {
            settings.account = None;
            save(settings, path)?;
        }
        removal_summary(target, removed_password, cleared_default)
    } else {
        let name = contacts::validate_nickname(target)?;
        if let Some(address) = contacts::remove_friend(settings, &name) {
            save(settings, path)?;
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

/// Builds the lines `hermes remove <address>` prints. Never includes the password itself.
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

/// Saves the app password in the keyring and remembers `account` and the
/// user's nickname in the settings file.
fn setup(account: &str, name: Option<&str>, settings: &mut Settings, path: Option<&Path>) -> Result<()> {
    println!("Account: {account}");
    let name = match name {
        Some(name) => Some(contacts::validate_display_name(name)?),
        None => prompt_nickname(settings.name.as_deref())?,
    };
    println!("Create an app password named \"Hermes\" in your Google Account (2-Step Verification must be on).");
    let password = rpassword::prompt_password("App password: ").context("could not read the password")?;
    let entry = secrets::entry_for(account)?;
    secrets::store(&entry, &password)?;
    println!("Saved in the system keyring. The login is checked the first time you run `hermes send` or `hermes inbox`.");

    settings.account = Some(account.to_owned());
    if name.is_some() {
        settings.name = name;
    }
    match path {
        Some(path) => {
            settings.save(path)?;
            let shown = settings.name.as_deref().unwrap_or("(no nickname)");
            println!("Saved {account} as your default account and {shown} as your nickname in {}.", path.display());
        }
        None => println!("No user configuration folder found; pass --account with each command."),
    }
    Ok(())
}

/// Builds the outgoing mail for `body` from `account` to `recipients`.
fn outgoing_message(account: &str, settings: &Settings, recipients: &contacts::Recipients, body: &str) -> OutgoingMessage {
    OutgoingMessage {
        from: account.to_owned(),
        from_name: settings.name.clone(),
        to: recipients.addresses.clone(),
        group: recipients.group.clone(),
        body: body.to_owned(),
        message_id: message::new_message_id(account),
        in_reply_to: None,
        date: unix_now(),
        kind: message::Kind::Chat,
    }
}

/// Sends `body` from `account` to the recipients named in `to`.
async fn send(account: &str, settings: &Settings, to: &str, body: &str) -> Result<()> {
    let recipients = contacts::resolve_recipients(settings, to)?;
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let outgoing = outgoing_message(account, settings, &recipients, body);
    GmailTransport::new(account, password).send(&outgoing).await?;
    match &recipients.group {
        Some(group) => println!("Sent to group {group} ({}).", recipients.addresses.join(", ")),
        None => println!("Sent to {}.", recipients.addresses.join(", ")),
    }
    Ok(())
}

/// Prints up to `limit` of the most recent chat messages for `account`, oldest first.
///
/// Only mail from saved friends is listed (Hermes mail, and replies written
/// in a mail app), plus the user's own chat mail. Chat requests found among
/// the recent mail are counted at the end.
async fn inbox(account: &str, settings: &Settings, limit: usize) -> Result<()> {
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let criteria = watch::chat_criteria(&contacts::friend_addresses(settings));
    let found = GmailTransport::new(account, password).recent(limit, &criteria).await?;
    let pending = invite::pending_requests(&found, settings, account);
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
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let transport = GmailTransport::new(account, password);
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

    let style = Style::detect();
    let interactive = std::io::stdin().is_terminal();
    let (lines_tx, mut lines_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let console = if interactive { console::start_input(lines_tx) } else { console::Console::plain() };
    console.line(&style.heading("HERMES"));
    if interactive {
        console.line(&style.muted("Type `<nickname> <message>` to send; /help lists the commands."));
    }
    let mut connected_before = false;
    let mut on_event = |event: watch::WatchEvent<'_>| match event {
        watch::WatchEvent::Connected { folder } => {
            if connected_before {
                console.line(&style.muted("Reconnected."));
            } else {
                let stop = if interactive { "/quit or Ctrl+C" } else { "Ctrl+C" };
                console.line(&style.muted(&format!("Watching {folder} for new messages from your friends. {stop} stops.")));
                connected_before = true;
            }
        }
        watch::WatchEvent::Message(message) => {
            let settings = settings.borrow();
            if watch::should_show(message, &settings, account) {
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
    let window = Window {
        transport: &transport,
        account,
        settings: &settings,
        requests: &requests,
        path,
        console: &console,
        style,
    };
    tokio::select! {
        watched = transport.watch(&criteria, &mut on_event) => watched?,
        chatted = chat_input(&window, &mut lines_rx), if interactive => chatted,
    }
    console.line(&style.muted("Stopped watching."));
    Ok(())
}

/// What the typed-line handler of the watch window works with.
struct Window<'a> {
    transport: &'a GmailTransport,
    account: &'a str,
    /// Shared with the watcher; see [`watch`] for how the borrows are kept apart.
    settings: &'a RefCell<Settings>,
    /// Chat requests shown in this window.
    requests: &'a RefCell<Vec<invite::Request>>,
    path: Option<&'a Path>,
    console: &'a console::Console,
    style: Style,
}

/// Handles lines typed into the watch window until `/quit` or end of input.
///
/// Problems with a single line, such as an unknown nickname, an invalid
/// friend or a failed send, are printed and do not stop the window.
async fn chat_input(window: &Window<'_>, lines: &mut tokio::sync::mpsc::UnboundedReceiver<String>) {
    let Window { transport, account, settings, requests, path, console, style } = *window;
    let mut target: Option<String> = None;
    while let Some(line) = lines.recv().await {
        match chat::parse_line(&line, target.as_deref()) {
            chat::Input::Nothing => {}
            chat::Input::Help => console.lines(chat::help_lines()),
            chat::Input::Quit => return,
            chat::Input::ClearTarget => {
                target = None;
                console.line("No default recipient; start each line with a nickname, group or address.");
            }
            chat::Input::SetTarget(spec) => match contacts::resolve_recipients(&settings.borrow(), &spec) {
                Ok(_) => {
                    console.line(&format!(
                        "Lines now go to {spec}; /to alone clears it, @<nickname> sends elsewhere once."
                    ));
                    target = Some(spec);
                }
                Err(error) => console.error(&format!("error: {error:#}")),
            },
            chat::Input::AddFriend { nickname, address } => {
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
            chat::Input::Send { to, body } => {
                // Resolve and build under a short borrow; the send itself awaits
                // without holding it, so the watcher can read the settings meanwhile.
                let prepared = {
                    let settings = settings.borrow();
                    contacts::resolve_recipients(&settings, &to)
                        .map(|recipients| (outgoing_message(account, &settings, &recipients, &body), recipients))
                };
                let (outgoing, recipients) = match prepared {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        console.error(&format!("error: {error:#}"));
                        continue;
                    }
                };
                match transport.send(&outgoing).await {
                    Ok(()) => {
                        let date = mail_parser::DateTime::from_timestamp(outgoing.date).to_rfc3339();
                        let settings = settings.borrow();
                        let group = recipients.group.as_deref();
                        let addresses = &recipients.addresses;
                        console.line(&view::sent_line_styled(&settings, addresses, group, &body, &date, style));
                    }
                    Err(error) => console.error(&format!("error: {error:#}")),
                }
            }
            chat::Input::Problem(message) => console.error(&message),
        }
    }
}

/// Sends an invitation or acceptance to `address` from the watch window and
/// reports the outcome there. The settings are borrowed only to build the
/// mail, not while it is sent.
async fn send_notice(window: &Window<'_>, address: &str, kind: message::Kind) {
    let Window { transport, account, settings, console, .. } = *window;
    let outgoing = match notice(account, &settings.borrow(), address, kind) {
        Ok(outgoing) => outgoing,
        Err(error) => return console.error(&format!("error: {error:#}")),
    };
    match transport.send(&outgoing).await {
        Ok(()) if kind == message::Kind::Accept => console.line("Sent an acceptance, so the chat opens on their side too."),
        Ok(()) => console.line(&format!("Sent an invitation to {}.", outgoing.to.join(", "))),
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
    use super::{notice, outgoing_message, removal_summary, save_acceptance, save_friend, save_group, save_ignored};
    use crate::config::Settings;
    use crate::message::{self, ChatMessage};
    use crate::{chat, contacts, view, watch};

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
        }
    }

    #[test]
    fn added_friend_counts_at_once_and_is_saved() {
        let path = temp_config("add");
        let mut settings = Settings::default();
        assert!(!watch::should_show(&message_from("joel@example.com"), &settings, "alice@example.com"));

        let line = save_friend(&mut settings, "Joel", "joel@example.com", Some(&path)).unwrap();
        assert_eq!(line, "Added friend joel (joel@example.com).");
        assert!(
            watch::should_show(&message_from("joel@example.com"), &settings, "alice@example.com"),
            "incoming filter"
        );
        assert_eq!(contacts::friend_addresses(&settings), vec!["joel@example.com".to_owned()], "searched for plain replies");
        assert_eq!(
            contacts::resolve_recipients(&settings, "joel").unwrap().addresses,
            vec!["joel+hermes@example.com".to_owned()],
            "send target"
        );
        assert_eq!(Settings::load(&path).unwrap(), settings, "written to the settings file");

        let line = save_friend(&mut settings, "joel", "joel.k@example.com", Some(&path)).unwrap();
        assert_eq!(line, "Updated friend joel (joel.k@example.com).");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn accepted_request_is_saved_and_shown_at_once() {
        let path = temp_config("accept");
        let mut settings = Settings::default();
        settings.ignored.insert("joel@example.com".into());
        let line = save_acceptance(&mut settings, "Joel+hermes@example.com", None, Some("Joel"), Some(&path)).unwrap();
        assert_eq!(line, "Accepted joel@example.com; saved as friend joel.");
        assert!(watch::should_show(&message_from("joel@example.com"), &settings, "alice@example.com"));
        assert_eq!(Settings::load(&path).unwrap(), settings, "written to the settings file");

        assert!(save_acceptance(&mut settings, "joel@example.com", None, None, Some(&path)).is_err(), "already a friend");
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
        assert!(save_friend(&mut settings, "joel", "not-an-address", Some(&path)).is_err());
        assert!(save_friend(&mut settings, "two words", "joel@example.com", Some(&path)).is_err());
        assert_eq!(settings, Settings::default());
        assert!(!path.exists());
    }

    /// Settings with friends joel and bob, saved to `path`.
    fn two_friends(path: &std::path::Path) -> Settings {
        let mut settings = Settings::default();
        save_friend(&mut settings, "joel", "joel@example.com", Some(path)).unwrap();
        save_friend(&mut settings, "bob", "bob@example.com", Some(path)).unwrap();
        settings
    }

    #[test]
    fn added_group_counts_at_once_and_is_saved() {
        let path = temp_config("group");
        let mut settings = two_friends(&path);

        let line = save_group(&mut settings, "Gang", "joel,bob", Some(&path)).unwrap();
        assert_eq!(line, "Saved group gang: joel, bob.");
        let recipients = contacts::resolve_recipients(&settings, "gang").unwrap();
        assert_eq!(recipients.group.as_deref(), Some("gang"), "send target");
        assert_eq!(Settings::load(&path).unwrap(), settings, "written to the settings file");
        assert!(view::friends_listing(&settings).iter().any(|line| line.contains("gang") && line.contains("joel, bob")));

        let line = save_group(&mut settings, "gang", "joel", Some(&path)).unwrap();
        assert_eq!(line, "Updated group gang: joel.");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn invalid_group_changes_nothing() {
        let path = temp_config("group-invalid");
        let mut settings = two_friends(&path);
        let before = settings.clone();
        let error = save_group(&mut settings, "gang", "joel,dave", Some(&path)).unwrap_err().to_string();
        assert!(error.contains("dave"), "unexpected error: {error}");
        assert!(save_group(&mut settings, "joel", "bob", Some(&path)).is_err(), "name taken by a friend");
        assert!(save_group(&mut settings, "gang", "joel", None).is_err(), "nowhere to save");
        assert_eq!(settings, before);
        assert_eq!(Settings::load(&path).unwrap(), before);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn group_line_in_the_window_sends_one_mail_to_everyone() {
        let path = temp_config("group-send");
        let mut settings = two_friends(&path);
        save_group(&mut settings, "gang", "joel,bob", Some(&path)).unwrap();

        for (line, target) in [("gang movie tonight?", None), ("movie tonight?", Some("gang")), ("@gang movie tonight?", Some("joel"))] {
            let chat::Input::Send { to, body } = chat::parse_line(line, target) else { panic!("{line:?} should send") };
            let recipients = contacts::resolve_recipients(&settings, &to).unwrap();
            let outgoing = outgoing_message("alice@example.com", &settings, &recipients, &body);
            assert_eq!(outgoing.to, vec!["joel+hermes@example.com".to_owned(), "bob+hermes@example.com".to_owned()]);

            let raw = message::build(&outgoing).unwrap();
            assert!(String::from_utf8_lossy(&raw).contains("X-Hermes-Group: gang\r\n"), "{line:?}: group header");
            let received = message::parse(&raw).unwrap();
            assert_eq!(received.to, outgoing.to, "{line:?}: everyone in To");
            assert_eq!(
                view::inbox_line(&received, &settings, "joel@example.com"),
                format!("[{}] alice@example.com (group gang): movie tonight?", received.date.clone().unwrap()),
                "{line:?}: shown with the group name"
            );
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn unsaved_friend_is_not_kept_in_memory() {
        let mut settings = Settings::default();
        let error = save_friend(&mut settings, "joel", "joel@example.com", None).unwrap_err().to_string();
        assert!(error.contains("no user configuration folder"), "unexpected error: {error}");
        assert_eq!(settings, Settings::default());
    }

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
