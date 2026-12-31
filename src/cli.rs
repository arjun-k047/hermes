//! Command-line interface definition.

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};

use crate::config;

/// Terminal chat with live delivery through Firebase, and Gmail as a fallback.
#[derive(Debug, Parser)]
#[command(name = "hermes", version, about)]
pub struct Cli {
    /// Your email address. Overrides the account saved by `hermes setup`;
    /// can also be set with the HERMES_ACCOUNT variable.
    #[arg(long, short = 'a', env = "HERMES_ACCOUNT", global = true)]
    pub account: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Set up your account: sign in to Hermes on Firebase (--firebase), or save
    /// a Gmail app password in the system keyring. Also remembers your address
    /// and nickname.
    Setup {
        /// Your email address, for example you@example.com.
        #[arg(value_name = "ADDRESS")]
        address: Option<String>,
        /// Nickname shown to the people you chat with. Asked for if not given.
        #[arg(long)]
        name: Option<String>,
        /// Sign up or sign in to Hermes on Firebase with a Hermes password,
        /// instead of saving a Gmail app password.
        #[arg(long)]
        firebase: bool,
        /// Make this the default account even if another one is saved. The
        /// first account set up becomes the default without it.
        #[arg(long = "default")]
        make_default: bool,
    },
    /// Send one chat message; the rest of the line is the message.
    #[command(visible_alias = "s")]
    Send {
        /// Recipients: friend nicknames, group names or full addresses,
        /// separated by commas (for example bob,carol). Addresses are sent to
        /// their +hermes form.
        to: String,
        /// Send the message without encryption, for a friend whose Hermes is
        /// older than 0.7 or who reads it in a mail app. Goes before the recipients.
        #[arg(long)]
        plain: bool,
        /// Message text. No quotes needed; everything after the recipients is sent.
        #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
        message: Vec<String>,
    },
    /// Show recent chat messages, including replies from friends written in a mail app.
    #[command(visible_alias = "i")]
    Inbox {
        /// Number of most recent messages to show.
        #[arg(long, short = 'n', default_value_t = 20)]
        limit: usize,
    },
    /// Chat window: print new messages from your friends as they arrive and
    /// send lines you type (`<nickname> <message>`; /help inside). /quit or Ctrl+C stops.
    #[command(visible_alias = "w")]
    Watch {
        /// Do not ring the terminal bell for new messages.
        #[arg(long, short = 'q')]
        quiet: bool,
        /// No longer has an effect: messages are shown only from accepted
        /// friends, and chat requests from anyone else appear in the window.
        #[arg(long, hide = true)]
        all: bool,
    },
    /// Save a friend under a nickname and send them an invitation, or change
    /// the address of an existing friend.
    Add {
        /// Short name to use instead of the address, for example bob.
        nickname: String,
        /// The friend's full address.
        address: String,
        /// Save the friend without sending an invitation mail.
        #[arg(long)]
        no_hello: bool,
    },
    /// Print the line a friend runs to add you; you then get their chat request.
    Invite,
    /// List chat requests from people you have not accepted yet.
    Requests {
        /// Number of most recent invitations to look through.
        #[arg(long, short = 'n', default_value_t = 50)]
        limit: usize,
    },
    /// Accept a chat request: save the sender as a friend and let them know.
    Accept {
        /// The address the request came from.
        address: String,
        /// Nickname to save them under. Taken from their name if not given.
        #[arg(long)]
        name: Option<String>,
    },
    /// Hide all chat requests from an address.
    Ignore {
        /// The address to ignore.
        address: String,
    },
    /// List your saved friends and groups.
    Friends,
    /// Compare a number with a friend to check that your messages are
    /// encrypted for each other and nobody else.
    Verify {
        /// Friend nickname or address.
        friend: String,
    },
    /// Move your encryption key to another computer, or replace it.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Create or replace a named group of friends.
    Group {
        /// Group name, for example team.
        name: String,
        /// Friend nicknames separated by commas, for example bob,carol.
        members: String,
    },
    /// Delete your Hermes account on Firebase: its stored messages, the
    /// friends it accepted, the account itself and its sign-in here. Uses the
    /// account from --account, HERMES_ACCOUNT or the default.
    #[command(name = "delete-account")]
    DeleteAccount {
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Sign out of Hermes on this computer. With --everywhere, end every
    /// sign-in of the account, also copies made elsewhere, by choosing a new
    /// Hermes password; this computer stays signed in.
    #[command(name = "sign-out")]
    SignOut {
        /// End the sign-ins on every computer and set a new Hermes password.
        #[arg(long)]
        everywhere: bool,
    },
    /// Remove a friend or group by name, or an address's saved app password
    /// and its default-account setting.
    #[command(visible_alias = "rm")]
    Remove {
        /// Friend nickname, group name or account address.
        #[arg(value_name = "NAME_OR_ADDRESS")]
        target: String,
    },
}

#[derive(Debug, Clone, Copy, Subcommand, PartialEq, Eq)]
pub enum KeyAction {
    /// Print your secret key, to use this account on another computer too.
    Export {
        /// Print the key of the message history on this computer instead, to
        /// keep with a backup.
        #[arg(long)]
        history: bool,
    },
    /// Use the key printed by `hermes key export` on your other computer.
    Import {
        /// Take back the key of the message history, printed by `hermes key
        /// export --history`.
        #[arg(long)]
        history: bool,
    },
    /// Make a new key. Friends are warned that it changed.
    Reset,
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
            Command::Setup { address, .. } => address.clone(),
            _ => None,
        };
        let Some(account) = positional.or_else(|| self.account.clone()).or(saved) else {
            bail!("no account set; run `hermes setup you@example.com` once, or pass --account");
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
        assert_eq!(cli.command, Command::Send { to: "bob@example.com".into(), plain: false, message: words("hello there") });
        if let Command::Send { message, .. } = &cli.command {
            assert_eq!(Command::message_text(message), "hello there");
        }
    }

    #[test]
    fn send_accepts_comma_separated_recipients() {
        let cli = parse(&["hermes", "s", "bob,carol", "hello"]);
        assert_eq!(cli.command, Command::Send { to: "bob,carol".into(), plain: false, message: words("hello") });
    }

    #[test]
    fn plain_counts_only_before_the_recipients() {
        let cli = parse(&["hermes", "send", "--plain", "peter", "hello"]);
        assert_eq!(cli.command, Command::Send { to: "peter".into(), plain: true, message: words("hello") });
        let cli = parse(&["hermes", "send", "peter", "use", "--plain"]);
        assert_eq!(cli.command, Command::Send { to: "peter".into(), plain: false, message: words("use --plain") });
    }

    #[test]
    fn parses_key_commands() {
        assert_eq!(parse(&["hermes", "verify", "peter"]).command, Command::Verify { friend: "peter".into() });
        for (arguments, action) in [
            (&["export"][..], KeyAction::Export { history: false }),
            (&["export", "--history"], KeyAction::Export { history: true }),
            (&["import"], KeyAction::Import { history: false }),
            (&["import", "--history"], KeyAction::Import { history: true }),
            (&["reset"], KeyAction::Reset),
        ] {
            assert_eq!(parse(&[&["hermes", "key"], arguments].concat()).command, Command::Key { action });
        }
        assert!(Cli::try_parse_from(["hermes", "key", "reset", "--history"]).is_err());
        assert!(Cli::try_parse_from(["hermes", "key"]).is_err());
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
    fn setup_takes_address_and_optional_name() {
        let cli = parse(&["hermes", "setup", "alice@example.com"]);
        assert_eq!(cli.command, Command::Setup { address: Some("alice@example.com".into()), name: None, firebase: false, make_default: false });
        assert_eq!(cli.resolve_account(None).unwrap(), "alice@example.com");
        let named = parse(&["hermes", "setup", "alice@example.com", "--name", "Alice Liddell"]);
        assert_eq!(
            named.command,
            Command::Setup { address: Some("alice@example.com".into()), name: Some("Alice Liddell".into()), firebase: false, make_default: false }
        );
        assert_eq!(
            parse(&["hermes", "setup", "alice@example.com", "--firebase"]).command,
            Command::Setup { address: Some("alice@example.com".into()), name: None, firebase: true, make_default: false }
        );
        assert_eq!(
            parse(&["hermes", "setup", "alice@example.com", "--firebase", "--default"]).command,
            Command::Setup { address: Some("alice@example.com".into()), name: None, firebase: true, make_default: true }
        );
    }

    #[test]
    fn parses_watch_and_its_options() {
        assert_eq!(parse(&["hermes", "watch"]).command, Command::Watch { quiet: false, all: false });
        assert_eq!(parse(&["hermes", "w"]).command, Command::Watch { quiet: false, all: false });
        assert_eq!(parse(&["hermes", "w", "--quiet"]).command, Command::Watch { quiet: true, all: false });
        assert_eq!(parse(&["hermes", "watch", "-q", "--all"]).command, Command::Watch { quiet: true, all: true });
    }

    #[test]
    fn parses_friend_and_group_commands() {
        assert_eq!(
            parse(&["hermes", "add", "bob", "bob@example.com"]).command,
            Command::Add { nickname: "bob".into(), address: "bob@example.com".into(), no_hello: false }
        );
        assert_eq!(
            parse(&["hermes", "add", "bob", "bob@example.com", "--no-hello"]).command,
            Command::Add { nickname: "bob".into(), address: "bob@example.com".into(), no_hello: true }
        );
        assert_eq!(parse(&["hermes", "friends"]).command, Command::Friends);
        assert_eq!(
            parse(&["hermes", "group", "team", "bob,carol"]).command,
            Command::Group { name: "team".into(), members: "bob,carol".into() }
        );
        assert!(Cli::try_parse_from(["hermes", "add", "bob"]).is_err());
        assert!(Cli::try_parse_from(["hermes", "group", "team"]).is_err());
    }

    #[test]
    fn parses_invitation_commands() {
        assert_eq!(parse(&["hermes", "invite"]).command, Command::Invite);
        assert_eq!(parse(&["hermes", "requests"]).command, Command::Requests { limit: 50 });
        assert_eq!(parse(&["hermes", "requests", "-n", "5"]).command, Command::Requests { limit: 5 });
        assert_eq!(
            parse(&["hermes", "accept", "erin@example.com"]).command,
            Command::Accept { address: "erin@example.com".into(), name: None }
        );
        assert_eq!(
            parse(&["hermes", "accept", "erin@example.com", "--name", "erin"]).command,
            Command::Accept { address: "erin@example.com".into(), name: Some("erin".into()) }
        );
        assert_eq!(parse(&["hermes", "ignore", "x@example.com"]).command, Command::Ignore { address: "x@example.com".into() });
        assert!(Cli::try_parse_from(["hermes", "accept"]).is_err());
        assert!(Cli::try_parse_from(["hermes", "ignore"]).is_err());
    }

    #[test]
    fn parses_delete_account() {
        let cli = parse(&["hermes", "delete-account", "-a", "alice@example.com"]);
        assert_eq!(cli.command, Command::DeleteAccount { yes: false });
        assert_eq!(cli.resolve_account(None).unwrap(), "alice@example.com");
        assert_eq!(parse(&["hermes", "delete-account", "--yes"]).command, Command::DeleteAccount { yes: true });
    }

    #[test]
    fn parses_sign_out() {
        assert_eq!(parse(&["hermes", "sign-out"]).command, Command::SignOut { everywhere: false });
        let cli = parse(&["hermes", "sign-out", "--everywhere", "-a", "bruce@example.com"]);
        assert_eq!(cli.command, Command::SignOut { everywhere: true });
        assert_eq!(cli.resolve_account(None).unwrap(), "bruce@example.com");
    }

    #[test]
    fn old_all_flag_still_parses() {
        assert_eq!(parse(&["hermes", "w", "--all"]).command, Command::Watch { quiet: false, all: true });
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
        let expected = Command::Remove { target: "alice@example.com".into() };
        assert_eq!(parse(&["hermes", "remove", "alice@example.com"]).command, expected);
        assert_eq!(parse(&["hermes", "rm", "alice@example.com"]).command, expected);
        assert_eq!(parse(&["hermes", "rm", "bob"]).command, Command::Remove { target: "bob".into() });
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
