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
//! - `hermes add`, `hermes friends` and `hermes group` manage friends and groups,
//! - `hermes remove <name or address>` (alias `rm`) removes a friend, a group,
//!   or an address's saved app password and default-account setting.

mod chat;
mod cli;
mod config;
mod console;
mod contacts;
mod message;
mod secrets;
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
        Command::Add { nickname, address } => return add(nickname, address, &mut settings, path),
        Command::Group { name, members } => return group(name, members, &mut settings, path),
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
        Command::Remove { .. } | Command::Add { .. } | Command::Group { .. } | Command::Friends => {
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

/// Saves a friend for `hermes add`.
fn add(nickname: &str, address: &str, settings: &mut Settings, path: Option<&Path>) -> Result<()> {
    println!("{}", save_friend(settings, nickname, address, path)?);
    Ok(())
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
/// Hermes mail is listed from anyone; ordinary mail only when it comes from a
/// saved friend, which is how replies written in a mail app appear.
async fn inbox(account: &str, settings: &Settings, limit: usize) -> Result<()> {
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let criteria = watch::chat_criteria(&contacts::friend_addresses(settings));
    let messages: Vec<_> = GmailTransport::new(account, password)
        .recent(limit, &criteria)
        .await?
        .into_iter()
        .filter(|message| watch::shown_in_inbox(message, settings, account))
        .collect();
    if messages.is_empty() {
        println!("No Hermes messages yet.");
    }
    for message in &messages {
        println!("{}", view::inbox_line(message, settings, account));
    }
    Ok(())
}

/// Prints new chat messages as they arrive and sends lines typed in the same
/// window, until `/quit` or Ctrl+C.
///
/// Only messages from saved friends are shown unless `show_all` is set;
/// `bell` rings the terminal bell after each message shown. When standard
/// input is not a terminal, typed input is not read and the window only
/// watches.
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
    show_all: bool,
) -> Result<()> {
    let password = secrets::load(&secrets::entry_for(account)?, account)?;
    let transport = GmailTransport::new(account, password);
    if !show_all && settings.friends.is_empty() {
        println!("No friends saved yet, so no messages will be shown; add one with /add, or use --all.");
    }
    let settings = RefCell::new(settings.clone());

    let interactive = std::io::stdin().is_terminal();
    let (lines_tx, mut lines_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let console = if interactive {
        let console = console::start_input(lines_tx);
        console.line("Type `<nickname> <message>` to send; /help lists the commands.");
        console
    } else {
        console::Console::plain()
    };
    let mut connected_before = false;
    let mut on_event = |event: watch::WatchEvent<'_>| match event {
        watch::WatchEvent::Connected { folder } => {
            if connected_before {
                console.line("Reconnected.");
            } else {
                let who = if show_all { "anyone" } else { "your friends" };
                let stop = if interactive { "/quit or Ctrl+C" } else { "Ctrl+C" };
                console.line(&format!("Watching {folder} for new messages from {who}. {stop} stops."));
                connected_before = true;
            }
        }
        watch::WatchEvent::Message(message) => {
            let settings = settings.borrow();
            if watch::should_show(message, &settings, show_all, account) {
                console.line(&watch::notification(&view::inbox_line(message, &settings, account), bell));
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
    tokio::select! {
        watched = transport.watch(&criteria, &mut on_event) => watched?,
        chatted = chat_input(&transport, account, &settings, path, &console, &mut lines_rx), if interactive => chatted,
    }
    console.line("Stopped watching.");
    Ok(())
}

/// Handles lines typed into the watch window until `/quit` or end of input.
///
/// Problems with a single line, such as an unknown nickname, an invalid
/// friend or a failed send, are printed and do not stop the window.
async fn chat_input(
    transport: &GmailTransport,
    account: &str,
    settings: &RefCell<Settings>,
    path: Option<&Path>,
    console: &console::Console,
    lines: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
) {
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
                match save_friend(&mut settings.borrow_mut(), &nickname, &address, path) {
                    Ok(line) => console.line(&line),
                    Err(error) => console.error(&format!("error: {error:#}")),
                }
            }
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
                        console.line(&view::sent_line(&settings, &recipients.addresses, group, &body, &date));
                    }
                    Err(error) => console.error(&format!("error: {error:#}")),
                }
            }
            chat::Input::Problem(message) => console.error(&message),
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
    use super::{outgoing_message, removal_summary, save_friend, save_group};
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
        }
    }

    #[test]
    fn added_friend_counts_at_once_and_is_saved() {
        let path = temp_config("add");
        let mut settings = Settings::default();
        assert!(!watch::should_show(&message_from("joel@example.com"), &settings, false, "alice@example.com"));

        let line = save_friend(&mut settings, "Joel", "joel@example.com", Some(&path)).unwrap();
        assert_eq!(line, "Added friend joel (joel@example.com).");
        assert!(
            watch::should_show(&message_from("joel@example.com"), &settings, false, "alice@example.com"),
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
