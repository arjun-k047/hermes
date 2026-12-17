//! Colours for terminal output.
//!
//! Hermes uses the soft palette from its design: a green `HERMES` heading,
//! the user's own name in green, friends' names in pink, and dates and hints
//! in a muted grey. Message text keeps the terminal's own colour. Colours
//! are written as 24-bit ANSI sequences, which Windows Terminal, the Windows
//! console (cmd and PowerShell) and Konsole all show.
//!
//! Colour is used only when standard output is a terminal and the
//! `NO_COLOR` variable (https://no-color.org) is unset or empty. On Windows
//! the console must also accept ANSI sequences; [`Style::detect`] switches
//! that on, and leaves colour off if the console refuses. Text from other
//! people is cleaned before it is painted (see [`crate::view::clean`]), so
//! the only escape sequences printed are the ones added here.

use std::ffi::OsStr;
use std::io::IsTerminal;

/// A 24-bit colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rgb(u8, u8, u8);

/// The user's own name and the heading: soft green, #8FCB9B.
const GREEN: Rgb = Rgb(0x8F, 0xCB, 0x9B);
/// Friends' names: soft pink, #E8A3C0.
const PINK: Rgb = Rgb(0xE8, 0xA3, 0xC0);
/// Dates, hints and events: muted grey, #8B8F98.
const MUTED: Rgb = Rgb(0x8B, 0x8F, 0x98);

/// Whether output is painted, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    colour: bool,
}

impl Style {
    /// No colour: every method returns its text unchanged.
    pub const PLAIN: Style = Style { colour: false };
    /// Colour on.
    pub const COLOUR: Style = Style { colour: true };

    /// Chooses colour for standard output: on for a terminal unless
    /// `NO_COLOR` is set, and only if the terminal accepts ANSI sequences.
    pub fn detect() -> Style {
        let no_color = std::env::var_os("NO_COLOR");
        if colour_wanted(std::io::stdout().is_terminal(), no_color.as_deref()) && enable_ansi() {
            Style::COLOUR
        } else {
            Style::PLAIN
        }
    }

    /// The `HERMES` heading and other titles: bold green.
    pub fn heading(self, text: &str) -> String {
        self.paint(GREEN, true, text)
    }

    /// The user's own name: bold green.
    pub fn own(self, text: &str) -> String {
        self.paint(GREEN, true, text)
    }

    /// A friend's or another sender's name: bold pink.
    pub fn friend(self, text: &str) -> String {
        self.paint(PINK, true, text)
    }

    /// Dates, hints and events: muted grey.
    pub fn muted(self, text: &str) -> String {
        self.paint(MUTED, false, text)
    }

    fn paint(self, Rgb(red, green, blue): Rgb, bold: bool, text: &str) -> String {
        if !self.colour || text.is_empty() {
            return text.to_owned();
        }
        let weight = if bold { "1;" } else { "" };
        format!("\u{1b}[{weight}38;2;{red};{green};{blue}m{text}\u{1b}[0m")
    }
}

/// Decides whether colour is wanted, given whether output is a terminal and
/// the value of `NO_COLOR`. Any non-empty `NO_COLOR` turns colour off.
fn colour_wanted(is_terminal: bool, no_color: Option<&OsStr>) -> bool {
    is_terminal && no_color.is_none_or(OsStr::is_empty)
}

/// Lets the Windows console interpret ANSI sequences on standard output.
/// Returns `false` if the console does not support it (before Windows 10).
#[cfg(windows)]
fn enable_ansi() -> bool {
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE, SetConsoleMode,
    };
    // SAFETY: the standard output handle belongs to the process and stays
    // valid; GetConsoleMode writes only into `mode`.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(handle, &mut mode) == 0 {
            return false;
        }
        mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
            || SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

/// Unix terminals interpret ANSI sequences without being asked.
#[cfg(not(windows))]
fn enable_ansi() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_style_leaves_text_alone() {
        for paint in [Style::heading, Style::own, Style::friend, Style::muted] {
            assert_eq!(paint(Style::PLAIN, "Bob"), "Bob");
        }
    }

    #[test]
    fn colours_follow_the_palette() {
        assert_eq!(Style::COLOUR.own("Alice"), "\u{1b}[1;38;2;143;203;155mAlice\u{1b}[0m");
        assert_eq!(Style::COLOUR.heading("HERMES"), "\u{1b}[1;38;2;143;203;155mHERMES\u{1b}[0m");
        assert_eq!(Style::COLOUR.friend("Bob"), "\u{1b}[1;38;2;232;163;192mBob\u{1b}[0m");
        assert_eq!(Style::COLOUR.muted("[10:02]"), "\u{1b}[38;2;139;143;152m[10:02]\u{1b}[0m");
    }

    #[test]
    fn empty_text_gets_no_sequences() {
        assert_eq!(Style::COLOUR.friend(""), "");
    }

    #[test]
    fn colour_only_for_terminals_without_no_color() {
        assert!(colour_wanted(true, None));
        assert!(colour_wanted(true, Some(OsStr::new(""))), "an empty NO_COLOR does not count");
        assert!(!colour_wanted(true, Some(OsStr::new("1"))));
        assert!(!colour_wanted(false, None), "output to a file or pipe stays plain");
    }
}
