//! Interpreting lines typed into `hermes watch`.
//!
//! While watching, each line the user types is either a command starting with
//! `/` or a message to send. A message line starts with its recipients (a
//! nickname, group name, address, or a comma-separated list of them) followed
//! by the text. After `/to <recipients>` sets a default recipient, whole lines
//! go there; a line starting with `@recipients` still sends elsewhere once.
//! Recipients are resolved later, with the same rules as `hermes send`.
//! `/add`, `/group` and `/friends` do what `hermes add`, `hermes group` and
//! `hermes friends` do, without leaving the window, and `/accept` and
//! `/ignore` answer chat requests as `hermes accept` and `hermes ignore` do,
//! and `/r <message>` answers whoever wrote the last message shown.
//! A group name works as a recipient anywhere a nickname does.

/// What a typed line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// An empty line; nothing to do.
    Nothing,
    /// Show the in-window help.
    Help,
    /// Stop watching.
    Quit,
    /// Use these recipients for lines that do not name any.
    SetTarget(String),
    /// Forget the default recipients.
    ClearTarget,
    /// Save a friend, as `hermes add` does.
    AddFriend { nickname: String, address: String },
    /// List saved friends and groups, as `hermes friends` does.
    ListFriends,
    /// Create or replace a named group, as `hermes group` does.
    SetGroup { name: String, members: String },
    /// Accept a chat request, as `hermes accept` does.
    Accept { address: String, nickname: Option<String> },
    /// Hide chat requests from an address, as `hermes ignore` does.
    Ignore(String),
    /// Send `body` to the recipients in `to`.
    Send { to: String, body: String },
    /// Send `body` without encryption, as `hermes send --plain` does.
    SendPlain { to: String, body: String },
    /// Show the safety number for a friend, as `hermes verify` does, or
    /// confirm the one shown.
    Verify { friend: String, confirmed: bool },
    /// Send `body` to whoever wrote the last message shown.
    Reply(String),
    /// The line could not be used; the text explains why.
    Problem(String),
}

/// Interprets one typed line, given the current default recipients.
pub fn parse_line(line: &str, target: Option<&str>) -> Input {
    let line = line.trim();
    if line.is_empty() {
        return Input::Nothing;
    }
    if let Some(command) = line.strip_prefix('/') {
        return parse_command(command);
    }
    if let Some(addressed) = line.strip_prefix('@') {
        return match split_recipients(addressed) {
            Some((to, body)) => Input::Send { to: to.to_owned(), body: body.to_owned() },
            None => Input::Problem("write @<recipients> followed by the message, for example @bob hi".to_owned()),
        };
    }
    if let Some(target) = target {
        return Input::Send { to: target.to_owned(), body: line.to_owned() };
    }
    match split_recipients(line) {
        Some((to, body)) => Input::Send { to: to.to_owned(), body: body.to_owned() },
        None => Input::Problem(
            "start the line with a nickname, group or address and then the message, or set a default with /to <nickname>"
                .to_owned(),
        ),
    }
}

/// Interprets the text after a leading `/`.
fn parse_command(command: &str) -> Input {
    let (name, rest) = command.split_once(char::is_whitespace).unwrap_or((command, ""));
    let rest = rest.trim();
    match name.to_ascii_lowercase().as_str() {
        "help" | "?" => Input::Help,
        "quit" | "exit" => Input::Quit,
        "to" if rest.is_empty() => Input::ClearTarget,
        "to" if rest.contains(char::is_whitespace) => Input::Problem(
            "/to takes one nickname, group or address, or a comma-separated list without spaces".to_owned(),
        ),
        "to" => Input::SetTarget(rest.to_owned()),
        "add" => match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
            [nickname, address] => Input::AddFriend { nickname: (*nickname).to_owned(), address: (*address).to_owned() },
            _ => Input::Problem("use /add <nickname> <address>, for example /add dave dave@example.com".to_owned()),
        },
        "friends" => Input::ListFriends,
        "r" | "reply" if rest.is_empty() => Input::Problem("use /r <message> to answer the last message".to_owned()),
        "r" | "reply" => Input::Reply(rest.to_owned()),
        "plain" => match split_recipients(rest) {
            Some((to, body)) => Input::SendPlain { to: to.to_owned(), body: body.to_owned() },
            None => Input::Problem("use /plain <recipients> <message> to send without encryption".to_owned()),
        },
        "verify" => match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
            [friend] => Input::Verify { friend: (*friend).to_owned(), confirmed: false },
            [friend, yes] if yes.eq_ignore_ascii_case("yes") => {
                Input::Verify { friend: (*friend).to_owned(), confirmed: true }
            }
            _ => Input::Problem("use /verify <friend> to see the safety number, then /verify <friend> yes".to_owned()),
        },
        "group" => match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
            [name, members] => Input::SetGroup { name: (*name).to_owned(), members: (*members).to_owned() },
            _ => Input::Problem(
                "use /group <name> <nick1,nick2> with no spaces in the list, for example /group gang bob,carol".to_owned(),
            ),
        },
        "accept" => match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
            [address] if address.contains('@') => Input::Accept { address: (*address).to_owned(), nickname: None },
            [address, nickname] if address.contains('@') => {
                Input::Accept { address: (*address).to_owned(), nickname: Some((*nickname).to_owned()) }
            }
            _ => Input::Problem(
                "use /accept <address> [nickname], for example /accept dave@example.com or /accept dave@example.com dave"
                    .to_owned(),
            ),
        },
        "ignore" => match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
            [address] if address.contains('@') => Input::Ignore((*address).to_owned()),
            _ => Input::Problem("use /ignore <address>, for example /ignore someone@example.com".to_owned()),
        },
        _ => Input::Problem(format!("unknown command /{name}; type /help for the list")),
    }
}

/// Splits `text` into its first word (the recipients) and the rest (the
/// message), or `None` if either part is missing.
fn split_recipients(text: &str) -> Option<(&str, &str)> {
    let (to, body) = text.split_once(char::is_whitespace)?;
    let body = body.trim_start();
    (!to.is_empty() && !body.is_empty()).then_some((to, body))
}

/// Lines shown for `/help`.
pub fn help_lines() -> Vec<&'static str> {
    vec![
        "  <recipients> <message>   send, e.g. `bob hello` or `bob,carol dinner at 8?` or `gang movie tonight?`",
        "  /to <recipients>         send later lines there without naming them; /to alone clears it",
        "  @<recipients> <message>  send to someone else once while /to is set",
        "  /add <nickname> <address>  save a friend; they count for incoming messages and as a recipient right away",
        "  /group <name> <nick1,nick2>  create or replace a group; `<name> <message>` then sends one mail to all",
        "  /r <message>             answer whoever wrote the last message (the whole group for a group message)",
        "  /verify <friend>         show the number to compare with a friend; /verify <friend> yes confirms it",
        "  /plain <recipients> <message>  send without encryption, e.g. to a friend with an older Hermes",
        "  /friends                 list your friends and groups",
        "  /accept <address> [nickname]  accept a chat request; the sender is saved as a friend",
        "  /ignore <address>        hide chat requests from that address",
        "  /help                    show this help",
        "  /quit                    stop watching (Ctrl+C also works)",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send(to: &str, body: &str) -> Input {
        Input::Send { to: to.into(), body: body.into() }
    }

    #[test]
    fn empty_lines_do_nothing() {
        assert_eq!(parse_line("", None), Input::Nothing);
        assert_eq!(parse_line("   ", Some("erin")), Input::Nothing);
    }

    #[test]
    fn commands_are_recognised() {
        assert_eq!(parse_line("/help", None), Input::Help);
        assert_eq!(parse_line(" /HELP ", None), Input::Help);
        assert_eq!(parse_line("/?", None), Input::Help);
        assert_eq!(parse_line("/quit", None), Input::Quit);
        assert_eq!(parse_line("/exit", Some("erin")), Input::Quit);
    }

    #[test]
    fn to_sets_or_clears_the_default_recipients() {
        assert_eq!(parse_line("/to erin", None), Input::SetTarget("erin".into()));
        assert_eq!(parse_line("/to erin,bob", None), Input::SetTarget("erin,bob".into()));
        assert_eq!(parse_line("/to", Some("erin")), Input::ClearTarget);
        assert!(matches!(parse_line("/to erin bob", None), Input::Problem(_)), "recipients are one word");
    }

    #[test]
    fn unknown_commands_point_to_help() {
        let Input::Problem(message) = parse_line("/nope", None) else { panic!("expected a problem") };
        assert!(message.contains("/help"), "unexpected message: {message}");
    }

    #[test]
    fn first_word_names_the_recipients() {
        assert_eq!(parse_line("erin hello there", None), send("erin", "hello there"));
        assert_eq!(parse_line("erin,bob dinner at 8?", None), send("erin,bob", "dinner at 8?"));
        assert_eq!(parse_line("gang movie tonight?", None), send("gang", "movie tonight?"));
        assert_eq!(parse_line("bob@example.com  spaced  out", None), send("bob@example.com", "spaced  out"));
    }

    #[test]
    fn recipients_without_text_are_a_problem() {
        assert!(matches!(parse_line("erin", None), Input::Problem(_)));
        assert!(matches!(parse_line("erin   ", None), Input::Problem(_)));
    }

    #[test]
    fn default_recipients_receive_whole_lines() {
        assert_eq!(parse_line("movie tonight?", Some("gang")), send("gang", "movie tonight?"));
        assert_eq!(parse_line("erin is coming", Some("gang")), send("gang", "erin is coming"));
    }

    #[test]
    fn at_prefix_overrides_the_default_once() {
        assert_eq!(parse_line("@bob hi there", Some("gang")), send("bob", "hi there"));
        assert_eq!(parse_line("@erin,bob hi", None), send("erin,bob", "hi"));
        assert!(matches!(parse_line("@bob", Some("gang")), Input::Problem(_)));
        assert!(matches!(parse_line("@ hi", None), Input::Problem(_)));
    }

    #[test]
    fn add_takes_a_nickname_and_an_address() {
        assert_eq!(
            parse_line("/add erin erin@example.com", None),
            Input::AddFriend { nickname: "erin".into(), address: "erin@example.com".into() }
        );
        assert_eq!(
            parse_line("/ADD  Erin   erin@example.com ", Some("gang")),
            Input::AddFriend { nickname: "Erin".into(), address: "erin@example.com".into() }
        );
        for wrong in ["/add", "/add erin", "/add erin erin@example.com extra"] {
            let Input::Problem(message) = parse_line(wrong, None) else { panic!("{wrong:?} should be a problem") };
            assert!(message.contains("/add <nickname> <address>"), "unexpected message: {message}");
        }
    }

    #[test]
    fn group_takes_a_name_and_a_member_list() {
        assert_eq!(
            parse_line("/group gang erin,bob", None),
            Input::SetGroup { name: "gang".into(), members: "erin,bob".into() }
        );
        assert_eq!(
            parse_line("/GROUP Gang  erin,bob ", Some("erin")),
            Input::SetGroup { name: "Gang".into(), members: "erin,bob".into() }
        );
        for wrong in ["/group", "/group gang", "/group gang erin, bob"] {
            let Input::Problem(message) = parse_line(wrong, None) else { panic!("{wrong:?} should be a problem") };
            assert!(message.contains("/group <name> <nick1,nick2>"), "unexpected message: {message}");
        }
    }

    #[test]
    fn group_names_work_as_recipients() {
        assert_eq!(parse_line("gang movie tonight?", None), send("gang", "movie tonight?"));
        assert_eq!(parse_line("/to gang", None), Input::SetTarget("gang".into()));
        assert_eq!(parse_line("@gang see you", Some("erin")), send("gang", "see you"));
    }

    #[test]
    fn friends_lists_saved_friends() {
        assert_eq!(parse_line("/friends", None), Input::ListFriends);
        assert_eq!(parse_line("/Friends", Some("gang")), Input::ListFriends);
    }

    #[test]
    fn accept_takes_an_address_and_an_optional_nickname() {
        assert_eq!(
            parse_line("/accept erin@example.com", None),
            Input::Accept { address: "erin@example.com".into(), nickname: None }
        );
        assert_eq!(
            parse_line("/ACCEPT  erin@example.com  Erin ", Some("gang")),
            Input::Accept { address: "erin@example.com".into(), nickname: Some("Erin".into()) }
        );
        for wrong in ["/accept", "/accept erin", "/accept erin@example.com erin extra"] {
            let Input::Problem(message) = parse_line(wrong, None) else { panic!("{wrong:?} should be a problem") };
            assert!(message.contains("/accept <address>"), "unexpected message: {message}");
        }
    }

    #[test]
    fn ignore_takes_one_address() {
        assert_eq!(parse_line("/ignore erin@example.com", None), Input::Ignore("erin@example.com".into()));
        for wrong in ["/ignore", "/ignore erin", "/ignore a@example.com b@example.com"] {
            let Input::Problem(message) = parse_line(wrong, None) else { panic!("{wrong:?} should be a problem") };
            assert!(message.contains("/ignore <address>"), "unexpected message: {message}");
        }
    }

    #[test]
    fn r_answers_the_last_message() {
        assert_eq!(parse_line("/r hell yeah", None), Input::Reply("hell yeah".into()));
        assert_eq!(parse_line("/R  see you ", Some("gang")), Input::Reply("see you".into()));
        assert_eq!(parse_line("/reply ok", None), Input::Reply("ok".into()));
        let Input::Problem(message) = parse_line("/r", None) else { panic!("/r alone is a problem") };
        assert!(message.contains("/r <message>"), "{message}");
    }

    #[test]
    fn verify_and_plain_take_what_they_need() {
        let verify = |confirmed| Input::Verify { friend: "peter".into(), confirmed };
        assert_eq!(parse_line("/verify peter", None), verify(false));
        assert_eq!(parse_line("/VERIFY peter YES", Some("gang")), verify(true));
        let plain = Input::SendPlain { to: "peter,clark".into(), body: "see you".into() };
        assert_eq!(parse_line("/plain peter,clark see you", Some("gang")), plain);
        for wrong in ["/verify", "/verify peter no", "/verify peter yes please", "/plain", "/plain peter"] {
            assert!(matches!(parse_line(wrong, Some("gang")), Input::Problem(_)), "{wrong:?}");
        }
    }

    #[test]
    fn help_mentions_every_command() {
        let help = help_lines().join("\n");
        for needle in ["/verify", "/plain","/to", "/add", "/group", "/friends", "/accept", "/ignore", "/r ", "/help", "/quit", "@", "Ctrl+C"] {
            assert!(help.contains(needle), "help should mention {needle}");
        }
    }

    #[test]
    fn odd_lines_never_panic_or_send_an_empty_message() {
        let pieces = ["", " ", "/", "@", ",", "/to", "/r", "bob", "ആര്യ", "\u{0}", "\u{1b}[A", "\t", "a@b.c", "\u{a0}"];
        for first in pieces {
            for second in pieces {
                for third in pieces {
                    for target in [None, Some("bob")] {
                        let line = format!("{first}{second} {third}");
                        if let Input::Send { to, body } = parse_line(&line, target) {
                            assert!(!to.trim().is_empty() && !body.trim().is_empty(), "{line:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_mistyped_command_is_not_sent_as_a_message() {
        for line in ["/qiut", "/ignroe x@example.com", "/ hello", "//", "/accept@example.com"] {
            assert!(matches!(parse_line(line, Some("gang")), Input::Problem(_)), "{line:?}");
        }
    }
}
