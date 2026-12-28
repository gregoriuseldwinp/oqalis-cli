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

/// Whether we can show something only a human should see (the recovery key).
pub fn interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}
