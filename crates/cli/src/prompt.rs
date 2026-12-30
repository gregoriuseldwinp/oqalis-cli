//! Terminal input. Prompts go to stderr so stdout stays clean for data.

use std::io::{self, BufRead, IsTerminal, Write};

use zeroize::Zeroizing;

/// Reads one visible line (email, sign-in code).
pub fn line(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut buf = String::new();
    if io::stdin().lock().read_line(&mut buf)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no input"));
    }
    Ok(buf.trim().to_owned())
}

/// Reads a secret without echo. When stdin is not a terminal (scripts, CI) it
/// reads one line from stdin instead, like `docker login --password-stdin`.
pub fn secret(prompt: &str) -> io::Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        return rpassword::prompt_password(prompt).map(Zeroizing::new);
    }
    let mut buf = Zeroizing::new(String::new());
    if io::stdin().lock().read_line(&mut buf)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no input"));
    }
    let trimmed = Zeroizing::new(buf.trim_end_matches(['\r', '\n']).to_owned());
    Ok(trimmed)
}

/// Asks a yes/no question; anything but y/yes is no. Without a terminal the
/// answer is always no, so scripts never create things by accident.
pub fn confirm(question: &str) -> io::Result<bool> {
    if !io::stdin().is_terminal() {
        return Ok(false);
    }
    let answer = line(&format!("{question} [y/N] "))?;
    Ok(matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Text from the server or from a repository, made safe to print: control
/// characters (escape sequences, carriage returns) become `?`, so it cannot
/// redraw the terminal, for example over a fingerprint.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Whether we can show something only a human should see (the recovery key).
pub fn interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_replaced() {
        assert_eq!(printable("a@b.c"), "a@b.c");
        assert_eq!(printable("evil\u{1b}[2K\rfake"), "evil?[2K?fake");
        assert_eq!(printable("héllo wörld"), "héllo wörld");
    }
}
