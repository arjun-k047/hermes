//! First-run setup wizard: `hermes` with no command, before any account is set up.
//!
//! The wizard asks for the address, signs in to Hermes on Firebase (the
//! recommended route) and optionally adds Gmail, for friends who are not on
//! Hermes yet. For Gmail it explains 2-Step Verification, app passwords and
//! IMAP, checks the IMAP and SMTP logins before anything is saved, names the
//! step that failed, and writes a Gmail filter file for the `+hermes`
//! address.
//!
//! The questions go through [`Prompt`] and the work through [`Steps`], so the
//! whole conversation can be tested with scripted answers and no network.

use std::path::PathBuf;

use anyhow::{Result, bail};

use crate::config::{self, HERMES_FOLDER};

/// How the wizard talks to the user.
pub trait Prompt {
    /// Asks a question and returns the answer, or `None` at end of input.
    fn ask(&mut self, question: &str) -> Result<Option<String>>;
    /// Asks for a secret without showing it.
    fn secret(&mut self, question: &str) -> Result<String>;
    /// Shows a line.
    fn say(&mut self, text: &str);
}

/// What the wizard has done for it.
pub trait Steps {
    /// Signs up or signs in to Hermes on Firebase for `account`, as
    /// `hermes setup --firebase` does (it asks for the nickname too).
    fn firebase(&mut self, account: &str) -> Result<()>;
    /// Logs in to Gmail's IMAP and SMTP servers with `password`.
    fn check_gmail(&mut self, account: &str, password: &str) -> Result<std::result::Result<GmailCheck, GmailFailure>>;
    /// Saves the checked app password and remembers the account; asks for
    /// the nickname unless the Firebase step already did.
    fn save_gmail(&mut self, account: &str, password: &str, nickname_known: bool) -> Result<()>;
    /// Writes the Gmail filter file for `account` and returns where.
    fn write_filter(&mut self, account: &str) -> Result<PathBuf>;
}

/// The step of the Gmail check that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GmailStep {
    /// Reaching imap.gmail.com over TLS.
    ImapConnect,
    /// The IMAP login itself.
    ImapLogin,
    /// Reaching smtp.gmail.com over TLS.
    SmtpConnect,
    /// The SMTP login itself.
    SmtpLogin,
}

/// A failed Gmail check: which step, and the error it gave.
#[derive(Debug)]
pub struct GmailFailure {
    pub step: GmailStep,
    pub error: anyhow::Error,
}

/// What a passed Gmail check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GmailCheck {
    /// Gmail's "All Mail" folder is visible over IMAP.
    pub all_mail: bool,
}

/// What the wizard set up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub account: String,
    pub firebase: bool,
    pub gmail: bool,
}

/// Shown before the app password is asked for.
pub const GMAIL_HELP: &[&str] = &[
    "Gmail needs an app password, a 16-letter password just for Hermes. It is not your Google password.",
    "1. Turn on 2-Step Verification: https://myaccount.google.com/signinoptions/twosv",
    "2. Create an app password named \"Hermes\": https://myaccount.google.com/apppasswords",
    "3. If the login below fails at IMAP, check that IMAP is on: Gmail, Settings, See all settings, \
     Forwarding and POP/IMAP.",
    "The app password is kept only in this computer's system keyring.",
];

/// What to do about a failed step of the Gmail check.
pub fn explain(step: GmailStep) -> &'static str {
    match step {
        GmailStep::ImapConnect => {
            "Could not reach Gmail's IMAP server (imap.gmail.com, port 993). Check the internet connection, \
             and that no firewall blocks the port."
        }
        GmailStep::ImapLogin => {
            "Gmail refused the IMAP login. Check that you typed the app password (not your Google password), \
             that 2-Step Verification is on, and that IMAP is on in Gmail's settings."
        }
        GmailStep::SmtpConnect => {
            "Could not reach Gmail's SMTP server (smtp.gmail.com, port 465). Check the internet connection, \
             and that no firewall blocks the port."
        }
        GmailStep::SmtpLogin => {
            "Reading mail works, but Gmail refused the SMTP login for sending. Create a new app password and \
             try again."
        }
    }
}

/// The lines shown when the wizard is done.
pub fn next_steps(outcome: &Outcome) -> Vec<String> {
    let mut lines = vec![
        format!("Hermes is set up for {}.", outcome.account),
        "Next:".to_owned(),
        "  hermes invite                  prints a line for a friend to run; you then get their chat request".to_owned(),
        "  hermes add peter peter@example.com   saves a friend and sends them an invitation".to_owned(),
        "  hermes watch                   opens the chat window (/help inside)".to_owned(),
    ];
    if !outcome.gmail {
        lines.push(format!("Gmail can be added later with `hermes setup {}`.", outcome.account));
    }
    lines
}

/// Gmail's filter file for `account`: mail to its `+hermes` address skips the
/// inbox and gets the Hermes label. Imported in Gmail under Settings,
/// Filters and Blocked Addresses, Import filters.
pub fn filter_xml(account: &str) -> Result<String> {
    let to = config::plus_address(&config::base_address(account))?;
    let property = |name: &str, value: &str| format!("<apps:property name='{name}' value='{}'/>", escape(value));
    Ok([
        "<?xml version='1.0' encoding='UTF-8'?>".to_owned(),
        "<feed xmlns='http://www.w3.org/2005/Atom' xmlns:apps='http://schemas.google.com/apps/2006'>".to_owned(),
        "<title>Mail Filters</title>".to_owned(),
        "<entry>".to_owned(),
        "<category term='filter'></category>".to_owned(),
        "<title>Hermes</title>".to_owned(),
        "<content></content>".to_owned(),
        property("to", &to),
        property("label", HERMES_FOLDER),
        property("shouldArchive", "true"),
        "</entry>".to_owned(),
        "</feed>".to_owned(),
        String::new(),
    ]
    .join("\n"))
}

/// Escapes text for an XML attribute in single quotes.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('\'', "&apos;").replace('"', "&quot;")
}

/// Asks a yes-or-no question. An empty answer takes `default`; end of input stops the wizard.
pub fn yes_no(prompt: &mut dyn Prompt, question: &str, default: bool) -> Result<bool> {
    let hint = if default { "[Y/n]" } else { "[y/N]" };
    loop {
        let Some(answer) = prompt.ask(&format!("{question} {hint} "))? else {
            bail!("setup stopped before it was finished; run `hermes` again to start over")
        };
        match answer.trim().to_ascii_lowercase().as_str() {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => prompt.say("Please answer y or n."),
        }
    }
}

/// Asks for the user's address until it is a valid one.
fn ask_address(prompt: &mut dyn Prompt) -> Result<String> {
    loop {
        let Some(answer) = prompt.ask("Your email address: ")? else {
            bail!("setup stopped before an address was given; nothing was saved");
        };
        let address = answer.trim();
        match config::validate_address(address) {
            Ok(()) => return Ok(address.to_owned()),
            Err(error) => prompt.say(&format!("{error}. Try again.")),
        }
    }
}

/// Runs the wizard.
pub fn run(prompt: &mut dyn Prompt, steps: &mut dyn Steps) -> Result<Outcome> {
    prompt.say("Welcome to Hermes. This sets up your account; it takes a few minutes.");
    let account = ask_address(prompt)?;
    let firebase = yes_no(
        prompt,
        "Use Hermes on Firebase? Messages arrive live, and no Gmail app password is needed.",
        true,
    )?;
    if firebase {
        steps.firebase(&account)?;
    }
    let mut gmail = !firebase || yes_no(prompt, "Also use Gmail, for friends who are not on Hermes yet?", false)?;
    if gmail {
        GMAIL_HELP.iter().for_each(|line| prompt.say(line));
        loop {
            // Google shows app passwords in groups of four, with spaces.
            let password: String = prompt.secret("App password: ")?.split_whitespace().collect();
            let failure = if password.is_empty() {
                None
            } else {
                match steps.check_gmail(&account, &password)? {
                    Ok(check) => {
                        prompt.say("Gmail login works, for reading (IMAP) and sending (SMTP).");
                        if !check.all_mail {
                            prompt.say(
                                "Gmail's \"All Mail\" folder is hidden from IMAP, so Hermes reads the Hermes label \
                                 and the inbox only. Gmail, Settings, Labels, \"Show in IMAP\" brings it back.",
                            );
                        }
                        steps.save_gmail(&account, &password, firebase)?;
                        let path = steps.write_filter(&account)?;
                        prompt.say(&format!("Wrote a Gmail filter to {}.", path.display()));
                        prompt.say(
                            "Import it in Gmail (Settings, See all settings, Filters and Blocked Addresses, Import \
                             filters) so chat mail skips your inbox and gets the Hermes label.",
                        );
                        break;
                    }
                    Err(failure) => Some(failure),
                }
            };
            match &failure {
                Some(failure) => {
                    prompt.say(explain(failure.step));
                    prompt.say(&format!("(The error was: {:#})", failure.error));
                }
                None => prompt.say("No app password was typed."),
            }
            if yes_no(prompt, "Try again?", true)? {
                continue;
            }
            if !firebase {
                bail!("setup stopped; nothing was saved for Gmail. Run `hermes` again when the app password is ready");
            }
            gmail = false;
            break;
        }
    }
    let outcome = Outcome { account, firebase, gmail };
    next_steps(&outcome).iter().for_each(|line| prompt.say(line));
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use anyhow::anyhow;

    use super::*;

    /// Answers from a script and keeps everything shown.
    #[derive(Default)]
    struct Script {
        answers: VecDeque<&'static str>,
        secrets: VecDeque<&'static str>,
        shown: Vec<String>,
    }

    impl Script {
        fn new(answers: &[&'static str], secrets: &[&'static str]) -> Self {
            Self { answers: answers.iter().copied().collect(), secrets: secrets.iter().copied().collect(), shown: vec![] }
        }

        fn text(&self) -> String {
            self.shown.join("\n")
        }
    }

    impl Prompt for Script {
        fn ask(&mut self, question: &str) -> Result<Option<String>> {
            self.shown.push(question.to_owned());
            Ok(self.answers.pop_front().map(str::to_owned))
        }

        fn secret(&mut self, question: &str) -> Result<String> {
            self.shown.push(question.to_owned());
            Ok(self.secrets.pop_front().expect("a secret was asked for that the script does not have").to_owned())
        }

        fn say(&mut self, text: &str) {
            self.shown.push(text.to_owned());
        }
    }

    /// Records the steps and answers each Gmail check from a list.
    #[derive(Default)]
    struct Done {
        checks: VecDeque<std::result::Result<GmailCheck, GmailStep>>,
        calls: Vec<String>,
    }

    impl Done {
        fn checking(checks: &[std::result::Result<GmailCheck, GmailStep>]) -> Self {
            Self { checks: checks.iter().copied().collect(), calls: vec![] }
        }
    }

    impl Steps for Done {
        fn firebase(&mut self, account: &str) -> Result<()> {
            self.calls.push(format!("firebase {account}"));
            Ok(())
        }

        fn check_gmail(&mut self, account: &str, password: &str) -> Result<std::result::Result<GmailCheck, GmailFailure>> {
            self.calls.push(format!("check {account} {password}"));
            Ok(self.checks.pop_front().expect("an unexpected check").map_err(|step| GmailFailure { step, error: anyhow!("refused") }))
        }

        fn save_gmail(&mut self, account: &str, password: &str, nickname_known: bool) -> Result<()> {
            self.calls.push(format!("save {account} {password} {nickname_known}"));
            Ok(())
        }

        fn write_filter(&mut self, account: &str) -> Result<PathBuf> {
            self.calls.push(format!("filter {account}"));
            Ok(PathBuf::from("hermes-filter.xml"))
        }
    }

    const PASS: std::result::Result<GmailCheck, GmailStep> = Ok(GmailCheck { all_mail: true });

    #[test]
    fn firebase_alone_is_the_default_route() {
        let mut prompt = Script::new(&["bruce@example.com", "", ""], &[]);
        let mut steps = Done::default();
        let outcome = run(&mut prompt, &mut steps).unwrap();
        assert_eq!(outcome, Outcome { account: "bruce@example.com".into(), firebase: true, gmail: false });
        assert_eq!(steps.calls, ["firebase bruce@example.com"]);
        assert!(prompt.text().contains("hermes invite") && prompt.text().contains("hermes watch"));
        assert!(prompt.text().contains("`hermes setup bruce@example.com`"), "says how to add Gmail later");
    }

    #[test]
    fn an_invalid_address_is_asked_for_again() {
        let mut prompt = Script::new(&["bruce", " bruce@example.com ", "y", "n"], &[]);
        let mut steps = Done::default();
        assert_eq!(run(&mut prompt, &mut steps).unwrap().account, "bruce@example.com");
        assert!(prompt.text().contains("for example friend@example.com. Try again."), "{}", prompt.text());
    }

    #[test]
    fn end_of_input_stops_before_anything_is_done() {
        let mut steps = Done::default();
        let error = run(&mut Script::new(&[], &[]), &mut steps).unwrap_err();
        assert!(error.to_string().contains("nothing was saved"), "{error}");
        assert!(steps.calls.is_empty());
    }

    #[test]
    fn gmail_is_checked_before_it_is_saved_and_gets_a_filter() {
        let mut prompt = Script::new(&["peter@example.com", "y", "y"], &["abcd efgh ijkl mnop"]);
        let mut steps = Done::checking(&[PASS]);
        let outcome = run(&mut prompt, &mut steps).unwrap();
        assert!(outcome.firebase && outcome.gmail);
        assert_eq!(
            steps.calls,
            [
                "firebase peter@example.com",
                "check peter@example.com abcdefghijklmnop",
                "save peter@example.com abcdefghijklmnop true",
                "filter peter@example.com",
            ]
        );
        let text = prompt.text();
        assert!(text.contains("2-Step Verification") && text.contains("apppasswords"), "{text}");
        assert!(text.contains("Import filters"), "{text}");
        assert!(!text.contains("abcd"), "the app password is never shown");
    }

    #[test]
    fn a_failed_step_is_named_and_can_be_retried() {
        let mut prompt = Script::new(&["clark@example.com", "n", "y"], &["wrong", "right"]);
        let mut steps = Done::checking(&[Err(GmailStep::ImapLogin), PASS]);
        let outcome = run(&mut prompt, &mut steps).unwrap();
        assert_eq!(outcome, Outcome { account: "clark@example.com".into(), firebase: false, gmail: true });
        assert_eq!(steps.calls, ["check clark@example.com wrong", "check clark@example.com right", "save clark@example.com right false", "filter clark@example.com"]);
        assert!(prompt.text().contains("Gmail refused the IMAP login"), "{}", prompt.text());
    }

    #[test]
    fn gmail_alone_that_fails_saves_nothing() {
        let mut prompt = Script::new(&["clark@example.com", "n", "n"], &["wrong"]);
        let mut steps = Done::checking(&[Err(GmailStep::SmtpLogin)]);
        let error = run(&mut prompt, &mut steps).unwrap_err();
        assert!(error.to_string().contains("nothing was saved for Gmail"), "{error}");
        assert_eq!(steps.calls, ["check clark@example.com wrong"]);
        assert!(prompt.text().contains("refused the SMTP login"));
    }

    #[test]
    fn with_firebase_a_failed_gmail_is_left_out() {
        let mut prompt = Script::new(&["bruce@example.com", "y", "y", "n"], &["  "]);
        let mut steps = Done::default();
        let outcome = run(&mut prompt, &mut steps).unwrap();
        assert!(outcome.firebase && !outcome.gmail);
        assert_eq!(steps.calls, ["firebase bruce@example.com"], "an empty password is not checked");
        assert!(prompt.text().contains("No app password was typed"));
    }

    #[test]
    fn a_hidden_all_mail_folder_is_mentioned() {
        let mut prompt = Script::new(&["bruce@example.com", "n"], &["pw"]);
        let mut steps = Done::checking(&[Ok(GmailCheck { all_mail: false })]);
        run(&mut prompt, &mut steps).unwrap();
        assert!(prompt.text().contains("Show in IMAP"));
    }

    #[test]
    fn yes_no_answers() {
        for (answers, default, expected) in [
            (&[""][..], true, true),
            (&[""], false, false),
            (&["Y"], false, true),
            (&["no"], true, false),
            (&["maybe", "yes"], false, true),
        ] {
            let mut prompt = Script::new(answers, &[]);
            assert_eq!(yes_no(&mut prompt, "Q?", default).unwrap(), expected, "{answers:?}");
        }
        assert!(yes_no(&mut Script::new(&[], &[]), "Q?", true).is_err(), "end of input is not an answer");
    }

    #[test]
    fn end_of_input_at_a_question_stops_without_reaching_gmail() {
        // Found by running the wizard with its input closed after the address:
        // it took the silence for "no Firebase" and waited for an app password.
        let mut prompt = Script::new(&["bruce@example.com"], &[]);
        let mut steps = Done::default();
        let error = run(&mut prompt, &mut steps).unwrap_err();
        assert!(error.to_string().contains("setup stopped"), "{error}");
        assert!(steps.calls.is_empty());
        assert!(!prompt.text().contains("App password"), "{}", prompt.text());
    }

    #[test]
    fn every_failed_step_says_what_to_check() {
        assert!(explain(GmailStep::ImapConnect).contains("993"));
        assert!(explain(GmailStep::ImapLogin).contains("IMAP is on"));
        assert!(explain(GmailStep::SmtpConnect).contains("465"));
        assert!(explain(GmailStep::SmtpLogin).contains("new app password"));
    }

    #[test]
    fn the_filter_files_hermes_mail_under_its_label() {
        let xml = filter_xml("Peter+work@Example.com").unwrap();
        assert!(xml.starts_with("<?xml version='1.0' encoding='UTF-8'?>\n<feed "), "{xml}");
        assert!(xml.contains("<apps:property name='to' value='peter+hermes@example.com'/>"), "{xml}");
        assert!(xml.contains("<apps:property name='label' value='Hermes'/>"), "{xml}");
        assert!(xml.contains("<apps:property name='shouldArchive' value='true'/>"), "{xml}");
        assert_eq!(xml.matches("<entry>").count(), 1);
        assert!(filter_xml("not an address").is_err());
        assert_eq!(escape("a'b&<c>\""), "a&apos;b&amp;&lt;c&gt;&quot;");
    }
}
