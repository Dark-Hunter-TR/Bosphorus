//! Shared policy for interactive "press Enter" pauses.
//!
//! Pauses are only allowed when both console streams are terminals and the
//! caller's window would otherwise close with output unread.

use std::io::{self, BufRead, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitPolicy {
    pub stdout_is_terminal: bool,
    pub stdin_is_terminal: bool,
    pub window_would_close: bool,
}

impl WaitPolicy {
    pub fn new(
        stdout_is_terminal: bool,
        stdin_is_terminal: bool,
        window_would_close: bool,
    ) -> Self {
        Self {
            stdout_is_terminal,
            stdin_is_terminal,
            window_would_close,
        }
    }

    pub fn should_wait(self) -> bool {
        self.stdout_is_terminal && self.stdin_is_terminal && self.window_would_close
    }

    /// Print `prompt` and wait for a line only when the policy allows it.
    /// Returns whether a wait actually happened. Redirected/piped streams
    /// never cause a read.
    pub fn pause<R: BufRead, W: Write>(
        self,
        prompt: &str,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<bool> {
        if !self.should_wait() {
            return Ok(false);
        }
        writeln!(writer, "\n{prompt}")?;
        writer.flush()?;
        let mut line = String::new();
        reader.read_line(&mut line)?;
        Ok(true)
    }
}

/// Apply `policy` to the process's standard streams.
pub fn wait_for_enter(policy: WaitPolicy, prompt: &str) -> bool {
    if !policy.should_wait() {
        return false;
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    policy
        .pause(prompt, &mut reader, &mut writer)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn wait_requires_tty_stdout_tty_stdin_and_closing_window() {
        assert!(!WaitPolicy::new(false, true, true).should_wait());
        assert!(!WaitPolicy::new(true, false, true).should_wait());
        assert!(!WaitPolicy::new(true, true, false).should_wait());
        assert!(WaitPolicy::new(true, true, true).should_wait());
    }

    #[test]
    fn redirected_streams_do_not_read_or_write() {
        for policy in [
            WaitPolicy::new(false, true, true),
            WaitPolicy::new(true, false, true),
            WaitPolicy::new(true, true, false),
        ] {
            let mut input = Cursor::new(b"secret line\n".to_vec());
            let before = input.position();
            let mut output = Vec::new();
            assert!(!policy
                .pause("press enter", &mut input, &mut output)
                .unwrap());
            assert_eq!(input.position(), before, "stdin must not be read");
            assert!(output.is_empty(), "no prompt on redirected output");
            assert!(!wait_for_enter(policy, "press enter"));
        }
    }

    #[test]
    fn terminal_pause_writes_prompt_and_consumes_one_line() {
        let mut input = Cursor::new(b"secret line\nnext\n".to_vec());
        let mut output = Vec::new();
        let waited = WaitPolicy::new(true, true, true)
            .pause("press enter", &mut input, &mut output)
            .unwrap();
        assert!(waited);
        assert_eq!(String::from_utf8(output).unwrap(), "\npress enter\n");
        assert_eq!(input.position(), b"secret line\n".len() as u64);
    }
}
