//! The terminal side of `hermes watch`: typed input and printed output that
//! never cut into each other.
//!
//! While the window waits for mail, the user may be halfway through typing a
//! line. Printing a new message straight to the terminal would put it in the
//! middle of that line and leave the rest of the input on the next one. So
//! typed input is read by a line editor (rustyline) on its own thread, and
//! everything the window prints goes through the editor's external printer,
//! which clears the input line, prints the text on its own line, and then
//! draws the prompt and the typed text again with the cursor where it was.
//! This works in the Windows console (cmd and PowerShell), Windows Terminal
//! and Unix terminals.
//!
//! When standard input or output is not a terminal, or the editor cannot be
//! started, input is read line by line and output is printed directly.

use std::cell::RefCell;
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustyline::error::ReadlineError;
use rustyline::{DefaultEditor, ExternalPrinter};
use tokio::sync::mpsc::UnboundedSender;

use crate::chat;

/// Shown at the start of the line being typed.
pub const PROMPT: &str = "> ";

/// Prints text above the line being edited.
type Printer = Box<dyn ExternalPrinter + Send>;

/// Where the watch window writes its output.
///
/// With a line editor running, text goes through the editor so the line
/// being typed is redrawn below it; otherwise it is printed directly.
/// Dropping the console puts the terminal back in the mode it had when
/// input started.
pub struct Console {
    printer: RefCell<Option<Printer>>,
    /// Set while the input thread may be inside the line editor.
    editing: Arc<AtomicBool>,
    _terminal: Option<TerminalMode>,
}

impl Console {
    /// Output printed directly, for a window that reads no typed input.
    pub fn plain() -> Self {
        Self { printer: RefCell::new(None), editing: Arc::new(AtomicBool::new(false)), _terminal: None }
    }

    /// Prints one line (or several separated by line breaks) as normal output.
    pub fn line(&self, text: &str) {
        self.emit(text, false);
    }

    /// Prints one line as an error. With a line editor running it appears in
    /// the same place as normal output; otherwise it goes to standard error.
    pub fn error(&self, text: &str) {
        self.emit(text, true);
    }

    /// Prints several lines as one block, so the input line is redrawn once.
    pub fn lines<S: AsRef<str>>(&self, lines: impl IntoIterator<Item = S>) {
        let block: Vec<String> = lines.into_iter().map(|line| line.as_ref().to_owned()).collect();
        self.line(&block.join("\n"));
    }

    fn emit(&self, text: &str, is_error: bool) {
        if let Some(printer) = self.printer.borrow_mut().as_mut()
            && printer.print(framed(text)).is_ok()
        {
            return;
        }
        if is_error {
            eprintln!("{text}");
        } else {
            println!("{text}");
        }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        // If the input thread is still waiting in the editor (the window is
        // closing for another reason than /quit, Ctrl+C or end of input), the
        // prompt is still on screen; end its line so later output starts on
        // a fresh one. `_terminal` is dropped after this and restores the mode.
        self.printer.get_mut().take();
        if self.editing.load(Ordering::SeqCst) {
            println!();
            let _ = std::io::stdout().flush();
        }
    }
}

/// Returns `text` ending in exactly one line break, as the editor expects.
///
/// When the editor is not waiting for a line, its printer writes the text
/// as it is, so the line break is always added here rather than left to it.
fn framed(text: &str) -> String {
    format!("{}\n", text.trim_end_matches(['\r', '\n']))
}

/// Reports whether `line` closes the window, so the input thread stops
/// reading instead of drawing another prompt.
fn ends_input(line: &str) -> bool {
    // Commands do not depend on the default recipient, so none is passed.
    chat::parse_line(line, None) == chat::Input::Quit
}

/// Starts reading typed lines on a separate thread and sends each one to
/// `lines`. Returns the console the window prints to.
///
/// Reading stops after `/quit`, at end of input or Ctrl+C (which closes
/// `lines`, so the window stops too), or when `lines` is closed.
pub fn start_input(lines: UnboundedSender<String>) -> Console {
    let terminal = TerminalMode::capture();
    let editing = Arc::new(AtomicBool::new(false));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Option<Printer>>();
    let thread_editing = Arc::clone(&editing);

    // When `main` returns, the process ends and this thread with it, even
    // while it is still waiting for input.
    std::thread::spawn(move || {
        let started = DefaultEditor::new().and_then(|mut editor| {
            let printer = editor.create_external_printer()?;
            Ok((editor, printer))
        });
        match started {
            Ok((mut editor, printer)) => {
                thread_editing.store(true, Ordering::SeqCst);
                let _ = ready_tx.send(Some(Box::new(printer)));
                edit_lines(&mut editor, &lines);
                thread_editing.store(false, Ordering::SeqCst);
            }
            Err(_) => {
                let _ = ready_tx.send(None);
                read_plain_lines(&lines);
            }
        }
    });

    let printer = ready_rx.recv().ok().flatten();
    let terminal = printer.as_ref().and(terminal);
    Console { printer: RefCell::new(printer), editing, _terminal: terminal }
}

/// Reads lines with the editor until the window closes. Lines are kept in
/// the editor's history, so the up arrow brings back earlier ones.
fn edit_lines(editor: &mut DefaultEditor, lines: &UnboundedSender<String>) {
    loop {
        match editor.readline(PROMPT) {
            Ok(line) => {
                if !line.trim().is_empty() {
                    let _ = editor.add_history_entry(line.as_str());
                }
                let last = ends_input(&line);
                if lines.send(line).is_err() || last {
                    return;
                }
            }
            // A resized window is redrawn by the editor; keep reading.
            Err(ReadlineError::Signal(_)) => {}
            // Ctrl+C, end of input (Ctrl+D on an empty line) or a terminal error.
            Err(_) => return,
        }
    }
}

/// Reads lines without an editor, for input that is not a usable terminal.
fn read_plain_lines(lines: &UnboundedSender<String>) {
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { return };
        let last = ends_input(&line);
        if lines.send(line).is_err() || last {
            return;
        }
    }
}

/// The terminal input mode saved when the chat window starts, restored when
/// it closes.
///
/// The editor switches the terminal to raw mode while it waits for a line
/// and switches it back when the line is done. If the window closes while
/// the editor is still waiting, for example after a login error, the
/// editor's own restore never runs; this guard makes sure the shell gets the
/// terminal back in the mode it left it in.
struct TerminalMode {
    #[cfg(windows)]
    mode: u32,
    #[cfg(unix)]
    attributes: libc::termios,
}

#[cfg(windows)]
impl TerminalMode {
    fn capture() -> Option<Self> {
        use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE};
        let mut mode = 0;
        // SAFETY: the standard input handle is owned by the process and stays
        // valid; GetConsoleMode only writes the mode into `mode`.
        let ok = unsafe { GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mut mode) };
        (ok != 0).then_some(Self { mode })
    }
}

#[cfg(windows)]
impl Drop for TerminalMode {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode};
        // SAFETY: as in `capture`; the mode was read from this same handle.
        unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), self.mode) };
    }
}

#[cfg(unix)]
impl TerminalMode {
    fn capture() -> Option<Self> {
        // SAFETY: `termios` is plain data, and tcgetattr fills it in for the
        // standard input descriptor, which stays open for the whole process.
        let mut attributes: libc::termios = unsafe { std::mem::zeroed() };
        let ok = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut attributes) } == 0;
        ok.then_some(Self { attributes })
    }
}

#[cfg(unix)]
impl Drop for TerminalMode {
    fn drop(&mut self) {
        // SAFETY: as in `capture`; the attributes were read from this descriptor.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.attributes) };
    }
}

#[cfg(not(any(windows, unix)))]
impl TerminalMode {
    fn capture() -> Option<Self> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Records what would have been printed above the input line.
    struct Recorder(Arc<Mutex<Vec<String>>>);

    impl ExternalPrinter for Recorder {
        fn print(&mut self, msg: String) -> rustyline::Result<()> {
            self.0.lock().unwrap().push(msg);
            Ok(())
        }
    }

    fn editing_console() -> (Console, Arc<Mutex<Vec<String>>>) {
        let printed = Arc::new(Mutex::new(Vec::new()));
        let console = Console {
            printer: RefCell::new(Some(Box::new(Recorder(Arc::clone(&printed))))),
            editing: Arc::new(AtomicBool::new(false)),
            _terminal: None,
        };
        (console, printed)
    }

    #[test]
    fn output_goes_above_the_input_line_one_line_each() {
        let (console, printed) = editing_console();
        console.line("[10:02] bob: hi");
        console.error("error: unknown nickname joel");
        assert_eq!(*printed.lock().unwrap(), vec!["[10:02] bob: hi\n", "error: unknown nickname joel\n"]);
    }

    #[test]
    fn several_lines_are_printed_as_one_block() {
        let (console, printed) = editing_console();
        console.lines(["  /help    show this help", "  /quit    stop watching"]);
        assert_eq!(*printed.lock().unwrap(), vec!["  /help    show this help\n  /quit    stop watching\n"]);
    }

    #[test]
    fn printed_text_ends_in_exactly_one_line_break() {
        assert_eq!(framed("hi"), "hi\n");
        assert_eq!(framed("hi\n"), "hi\n");
        assert_eq!(framed("hi\r\n\n"), "hi\n");
        assert_eq!(framed(""), "\n");
    }

    #[test]
    fn the_bell_is_kept() {
        assert_eq!(framed("[10:02] bob: hi\u{7}"), "[10:02] bob: hi\u{7}\n");
    }

    #[test]
    fn quit_ends_input_and_other_lines_do_not() {
        for quit in ["/quit", " /QUIT ", "/exit"] {
            assert!(ends_input(quit), "{quit:?} should end input");
        }
        for other in ["", "bob hi", "bob /quit", "/help", "/to bob", "@bob /quit"] {
            assert!(!ends_input(other), "{other:?} should not end input");
        }
    }
}
