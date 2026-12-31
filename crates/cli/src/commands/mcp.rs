//! `oqalis mcp`: a Model Context Protocol server over stdin and stdout, so an
//! AI coding assistant can work with the project's variables without a secret
//! value ever reaching it.
//!
//! What it offers is deliberately narrow:
//! - names, types, status and history: never a value;
//! - every call is first recorded on the server, with the account and the
//!   address it came from; a call that cannot be recorded is not carried out;
//! - nothing that answers a question a person has to answer. The server has
//!   no terminal, so sign-in, the vault, confirming a teammate and signing
//!   the membership fail closed, exactly as in CI;
//! - running a command with the variables only if the person who configured
//!   the server allowed it: by default not at all, with `--run` only the
//!   exact commands listed. There is no way to allow every command.
//!
//! A program that runs with the variables can read them. Output comes back
//! with secret values masked where they appear as they are, which stops an
//! accident, not a program written to get them out (encode, write to a file,
//! send away). That is why running is the person's decision, and why the
//! listed commands should be ones whose code the assistant does not rewrite.
//!
//! Standard output carries the protocol and nothing else; everything a
//! command would print for a person goes to standard error or into a result.

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Ctx;
use crate::commands::run::{Prepared, prepare};
use crate::commands::sync::linked;
use crate::error::CliError;

/// Set for the commands this server starts, so their requests carry the same
/// label as its own (see `Api::new`).
pub const CLIENT_ENV: &str = "OQALIS_CLIENT";

/// Protocol revisions this server speaks, newest first.
const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// One request line; far more than any call here needs.
const MAX_REQUEST_LEN: usize = 1 << 20;
/// What is returned of a command's output, per stream.
const MAX_OUTPUT_LEN: usize = 100_000;
/// Read beyond that, so that masking sees a value that straddles the cut.
const READ_SLACK: usize = 16 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 900;
/// One of this program's own read commands; they make a few requests.
const OWN_COMMAND_TIMEOUT: Duration = Duration::from_secs(90);
/// How long output is still collected after a command ended, in case
/// something it started keeps the output open.
const OUTPUT_GRACE: Duration = Duration::from_secs(2);
/// Shorter secrets would mask ordinary words and numbers in the output.
const MIN_MASKED_LEN: usize = 4;
/// A line of a multi-line secret is masked on its own from this length.
const MIN_MASKED_LINE_LEN: usize = 6;

const INSTRUCTIONS: &str = "This project's environment variables are kept in OQALIS, end-to-end \
encrypted. If a `run` tool is offered, use it to start what needs them: the values go into the \
command, not to you. Never read, print or commit the dotenv file, and never try to obtain a \
secret value. If a \
result says a person must do something (sign in, unlock the vault, confirm a teammate, sign the \
membership), stop and tell the person. Call `guide` for the full rules.";

/// What the person who started the server lets the assistant run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunPolicy {
    /// Nothing: the `run` tool is not offered.
    Never,
    /// Exactly these commands, each as its program and arguments.
    Listed(Vec<Vec<String>>),
}

impl RunPolicy {
    /// From `--run "<command>"` (repeatable). A listed command is split on
    /// spaces: no shell, no quoting, no expansion.
    pub fn new(listed: &[String]) -> Result<Self, CliError> {
        if listed.is_empty() {
            return Ok(Self::Never);
        }
        listed
            .iter()
            .map(|command| {
                let parts: Vec<String> =
                    command.split_whitespace().map(str::to_owned).collect();
                if parts.is_empty() {
                    return Err(CliError::msg("`--run` needs a command"));
                }
                if command.contains(['"', '\'', '\\', '$', '`', ';', '|', '&', '<', '>']) {
                    return Err(CliError::msg(format!(
                        "`--run {command}`: the command is started directly, without a shell, so quotes, \
                         pipes and variables do not work; list a script instead"
                    )));
                }
                Ok(parts)
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self::Listed)
    }

    fn permits(&self, command: &[String]) -> bool {
        match self {
            Self::Never => false,
            Self::Listed(allowed) => allowed.iter().any(|a| a == command),
        }
    }
}

fn tools(policy: &RunPolicy) -> Value {
    let mut listed = read_tools();
    let run_description = match policy {
        RunPolicy::Never => return listed,
        RunPolicy::Listed(allowed) => format!(
            "Run one of the commands the project's owner allowed, with the environment variables of the \
             latest snapshot. Allowed, exactly as written: {}. Nothing else runs. Returns the exit code \
             and the output, with secret values masked.",
            allowed
                .iter()
                .map(|c| format!("`{}`", c.join(" ")))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    if let Some(tools) = listed.as_array_mut() {
        tools.push(json!({
            "name": "run",
            "description": run_description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "array", "items": { "type": "string" }, "minItems": 1,
                        "description": "The program and its arguments, e.g. [\"npm\", \"test\"]."
                    },
                    "timeout_seconds": {
                        "type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT_SECS,
                        "description": "Stop the command after this long (default 120)."
                    }
                },
                "required": ["command"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": true }
        }));
    }
    listed
}

/// The tools that only read, and never a value.
fn read_tools() -> Value {
    let none = json!({ "type": "object", "properties": {}, "additionalProperties": false });
    let read_only = json!({ "readOnlyHint": true, "openWorldHint": false });
    json!([
        {
            "name": "status",
            "description": "What is set up for this project and the next step (and whether the person has \
                            to take it), who is signed in, which project and environment the directory is \
                            linked to, and whether the local dotenv file and the server differ. No values. \
                            Call this first.",
            "inputSchema": none, "annotations": read_only
        },
        {
            "name": "list_variables",
            "description": "Names and types (secret or variable) of the environment variables in the latest \
                            snapshot. No values of either type: they cannot be obtained through this server.",
            "inputSchema": none, "annotations": read_only
        },
        {
            "name": "history",
            "description": "Recent revisions of this environment: number, time and author.",
            "inputSchema": none, "annotations": read_only
        },
        {
            "name": "guide",
            "description": "The rules for working with OQALIS as an AI assistant: safe commands, commands only a \
                            person can run, and what each message means.",
            "inputSchema": none, "annotations": read_only
        }
    ])
}

/// A tool's answer: text for the assistant, and whether it is an error.
struct Answer {
    text: String,
    is_error: bool,
}

impl Answer {
    fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
        }
    }
}

/// How a bounded command ended.
struct Finished {
    code: Option<i32>,
    timed_out: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// More was printed than is kept.
    cut: bool,
    /// Something the command started still held the output when collecting
    /// stopped; what came later is not included.
    left_open: bool,
}

/// What a reader thread has kept of a stream so far, and whether more came
/// than is kept.
type Collected = (Arc<Mutex<Vec<u8>>>, Arc<Mutex<bool>>);

/// Collects a stream into a shared buffer of at most `cap` bytes and says
/// when the stream ended.
fn collect(stream: impl Read + Send + 'static, cap: usize, done: mpsc::Sender<()>) -> Collected {
    let kept = Arc::new(Mutex::new(Vec::new()));
    let cut = Arc::new(Mutex::new(false));
    let (into, over) = (Arc::clone(&kept), Arc::clone(&cut));
    std::thread::spawn(move || {
        let mut stream = stream;
        let mut buffer = [0u8; 8192];
        while let Ok(n) = stream.read(&mut buffer) {
            if n == 0 {
                break;
            }
            if let Ok(mut kept) = into.lock() {
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(&buffer[..n.min(room)]);
                if n > room
                    && let Ok(mut over) = over.lock()
                {
                    *over = true;
                }
            }
        }
        let _ = done.send(());
    });
    (kept, cut)
}

/// Starts `child` without a terminal, in its own process group, and waits at
/// most `timeout`. It never waits longer than that plus a short grace, also
/// when something the command started keeps running with the output open.
fn run_bounded(mut child: Command, timeout: Duration, cap: usize) -> std::io::Result<Finished> {
    // Its own process group, so that stopping it also stops what it started.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut child, 0);
    let mut running = child
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // The command has its own copy of the environment now.
    drop(child);
    let (done, ended) = mpsc::channel();
    let out = running.stdout.take().map(|s| collect(s, cap, done.clone()));
    let err = running.stderr.take().map(|s| collect(s, cap, done.clone()));
    drop(done);
    let streams = usize::from(out.is_some()) + usize::from(err.is_some());

    let deadline = Instant::now() + timeout;
    let (status, timed_out) = loop {
        match running.try_wait() {
            Ok(Some(status)) => break (Some(status), false),
            Ok(None) if Instant::now() >= deadline => {
                stop(&mut running);
                break (running.wait().ok(), true);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break (None, false),
        }
    };
    // The streams end when everything holding them has ended. Not waited for
    // beyond a short grace: a server or watcher the command left running
    // must not hold this call open.
    let grace = Instant::now() + OUTPUT_GRACE;
    let mut closed = 0;
    while closed < streams {
        match ended.recv_timeout(grace.saturating_duration_since(Instant::now())) {
            Ok(()) => closed += 1,
            Err(_) => break,
        }
    }
    let take = |part: Option<Collected>| match part {
        Some((kept, cut)) => (
            kept.lock().map(|k| k.clone()).unwrap_or_default(),
            cut.lock().map(|c| *c).unwrap_or(false),
        ),
        None => (Vec::new(), false),
    };
    let ((stdout, out_cut), (stderr, err_cut)) = (take(out), take(err));
    Ok(Finished {
        code: status.and_then(|s| s.code()),
        timed_out,
        stdout,
        stderr,
        cut: out_cut || err_cut,
        left_open: closed < streams,
    })
}

/// Ends a command that ran out of time, with everything it started.
fn stop(running: &mut std::process::Child) {
    // The group is signalled through `kill`, the program: the system call
    // would need unsafe code, which this crate forbids. By its fixed path and
    // with an empty environment: a `kill` found on PATH could be anyone's,
    // and this process may hold the account's credentials.
    #[cfg(unix)]
    for kill in ["/bin/kill", "/usr/bin/kill"] {
        if std::path::Path::new(kill).exists() {
            let _ = Command::new(kill)
                .args(["-KILL", "--", &format!("-{}", running.id())])
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            break;
        }
    }
    let _ = running.kill();
}

/// Runs this same program with `args` and no terminal, and returns what it
/// printed. Without a terminal every question a person must answer is
/// answered "no", so nothing is trusted or changed on the assistant's word.
/// The command knows it serves an assistant and prints no values.
fn own_command(args: &[&str]) -> Answer {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => return Answer::error(format!("cannot start oqalis: {e}")),
    };
    let mut command = Command::new(exe);
    command.args(args).env(CLIENT_ENV, "mcp");
    match run_bounded(command, OWN_COMMAND_TIMEOUT, MAX_OUTPUT_LEN) {
        Ok(done) => {
            let mut text = String::from_utf8_lossy(&done.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&done.stderr);
            if !stderr.trim().is_empty() {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&stderr);
            }
            if done.timed_out {
                text.push_str("\n[stopped: it took too long]");
            }
            Answer {
                text: clip(text),
                is_error: done.timed_out || done.code != Some(0),
            }
        }
        Err(e) => Answer::error(format!("cannot start oqalis: {e}")),
    }
}

fn clip(mut text: String) -> String {
    if text.len() > MAX_OUTPUT_LEN {
        let mut cut = MAX_OUTPUT_LEN;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n[output cut]");
    }
    text
}

/// What to look for in a command's output: each secret value, and each line
/// of a secret that has several (a key or a JSON credential printed with a
/// prefix or indentation is otherwise missed). Longest first.
fn needles(secrets: &[(String, Zeroizing<String>)]) -> Vec<(&str, &str)> {
    let mut found: Vec<(&str, &str)> = Vec::new();
    for (name, value) in secrets {
        if value.len() >= MIN_MASKED_LEN {
            found.push((name.as_str(), value.as_str()));
        }
        if value.contains('\n') {
            for line in value.lines().map(str::trim) {
                if line.len() >= MIN_MASKED_LINE_LEN {
                    found.push((name.as_str(), line));
                }
            }
        }
    }
    found.sort_by_key(|(_, value)| std::cmp::Reverse(value.len()));
    found.dedup();
    found
}

/// Replaces every secret value in `text` with its name, in one pass over the
/// original text, so a marker is never rewritten by a shorter value. This
/// covers a value printed as it is. One that a program transforms before
/// printing (encodes, hashes, splits, reverses) is not recognised: masking
/// stops an accident, not a program written to get a value out.
fn mask(text: &str, secrets: &[(String, Zeroizing<String>)]) -> String {
    let needles = needles(secrets);
    if needles.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        match needles.iter().find(|(_, value)| rest.starts_with(value)) {
            Some((name, value)) => {
                out.push_str("[secret ");
                out.push_str(name);
                out.push(']');
                rest = &rest[value.len()..];
            }
            None => {
                out.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    out
}

/// One stream of a command's output as the assistant gets it. Masked before
/// it is cut; and when more was printed than was read, the end is dropped by
/// the length of the longest secret, so no part of a value is left there.
fn presentable(bytes: &[u8], read_cut: bool, secrets: &[(String, Zeroizing<String>)]) -> String {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    if read_cut {
        let longest = secrets.iter().map(|(_, v)| v.len()).max().unwrap_or(0);
        let mut keep = text.len().saturating_sub(longest);
        while !text.is_char_boundary(keep) {
            keep -= 1;
        }
        text.truncate(keep);
    }
    let masked = mask(&text, secrets);
    let cut = read_cut || masked.len() > MAX_OUTPUT_LEN;
    let mut shown = clip(masked);
    if cut && !shown.ends_with("[output cut]") {
        shown.push_str("\n[output cut]");
    }
    shown
}

/// Records on the server that the assistant asked for `tool`, before it is
/// carried out. The server keeps it with the account, the token and the
/// address it came from. Without that record nothing is done: what an
/// assistant does through this server can always be traced.
fn record(ctx: &Ctx, tool: &str, detail: Option<&str>) -> Result<(), String> {
    let linked = linked(ctx).map_err(|e| e.to_string())?;
    let token = ctx.token().map_err(|e| e.to_string())?;
    ctx.api
        .assistant_event(&token, linked.link.environment_id, tool, detail)
        .map_err(|e| match e.status() {
            Some(404 | 405) => {
                "this server does not record what an assistant does yet, so nothing is \
                                done for one; the person can run the command themselves"
                    .to_owned()
            }
            _ => format!(
                "the request could not be recorded on the server, so it was not carried out ({})",
                CliError::from(e)
            ),
        })
}

fn run_tool(ctx: &Ctx, policy: &RunPolicy, arguments: &Value) -> Answer {
    let Some(command) = arguments.get("command").and_then(Value::as_array) else {
        return Answer::error("`command` must be an array of strings");
    };
    let command: Option<Vec<String>> = command
        .iter()
        .map(|part| part.as_str().map(str::to_owned))
        .collect();
    let Some(command) = command.filter(|c| !c.is_empty()) else {
        return Answer::error("`command` must be a non-empty array of strings");
    };
    // Checked before anything is recorded or decrypted.
    if !policy.permits(&command) {
        return Answer::error(match policy {
            RunPolicy::Listed(allowed) => format!(
                "that command is not allowed here. The project's owner allowed exactly: {}. \
                 To run something else, ask the person to add it to the server's `--run` list.",
                allowed
                    .iter()
                    .map(|c| format!("`{}`", c.join(" ")))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            RunPolicy::Never => {
                "running commands is not enabled on this server; ask the person to allow it"
                    .to_owned()
            }
        });
    }
    let timeout = match arguments.get("timeout_seconds") {
        None | Some(Value::Null) => DEFAULT_TIMEOUT_SECS,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=MAX_TIMEOUT_SECS).contains(&n) => n,
            _ => {
                return Answer::error(format!("`timeout_seconds` must be 1 to {MAX_TIMEOUT_SECS}"));
            }
        },
    };
    if let Err(reason) = record(ctx, "run", Some(&command.join(" "))) {
        return Answer::error(reason);
    }
    let command: Vec<OsString> = command.into_iter().map(OsString::from).collect();

    // Loader variables are never passed here: whoever can write the snapshot
    // would otherwise choose what code the assistant's command loads.
    match prepare(ctx, &command, false) {
        Ok(prepared) => execute(prepared, timeout),
        Err(e) => Answer::error(e.to_string()),
    }
}

/// Starts a prepared command, waits at most `timeout` seconds, and returns
/// its exit code and output with secret values masked.
fn execute(prepared: Prepared, timeout: u64) -> Answer {
    let Prepared {
        child,
        program,
        secrets,
        held_back,
    } = prepared;
    let done = match run_bounded(
        child,
        Duration::from_secs(timeout),
        MAX_OUTPUT_LEN + READ_SLACK,
    ) {
        Ok(done) => done,
        Err(e) => return Answer::error(format!("cannot run `{program}`: {e}")),
    };
    let out = presentable(&done.stdout, done.cut, &secrets);
    let err = presentable(&done.stderr, done.cut, &secrets);
    drop(secrets);

    let mut text = match (done.timed_out, done.code) {
        (true, _) => format!("stopped after {timeout} seconds\n"),
        (false, Some(code)) => format!("exit code {code}\n"),
        (false, None) => "ended by a signal\n".to_owned(),
    };
    if !held_back.is_empty() {
        text.push_str(&format!(
            "note: {} not passed to the command: they change which code a program loads.\n",
            held_back.join(", ")
        ));
    }
    if done.left_open {
        text.push_str(
            "note: something the command started is still running; its later output is not shown.\n",
        );
    }
    if !out.is_empty() {
        text.push_str("--- stdout\n");
        text.push_str(&out);
        if !out.ends_with('\n') {
            text.push('\n');
        }
    }
    if !err.is_empty() {
        text.push_str("--- stderr\n");
        text.push_str(&err);
    }
    Answer {
        text,
        is_error: done.timed_out || done.code != Some(0),
    }
}

/// A read tool: recorded first, then answered by this program's own command.
fn read_tool(ctx: &Ctx, tool: &str, commands: &[&[&str]]) -> Answer {
    if let Err(reason) = record(ctx, tool, None) {
        return Answer::error(reason);
    }
    read_tool_unrecorded(commands)
}

fn read_tool_unrecorded(commands: &[&[&str]]) -> Answer {
    let mut text = String::new();
    let mut is_error = false;
    for args in commands {
        let part = own_command(args);
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(part.text.trim_end());
        is_error |= part.is_error;
    }
    Answer { text, is_error }
}

fn call_tool(
    context: &dyn Fn() -> Result<Ctx, CliError>,
    policy: &RunPolicy,
    name: &str,
    arguments: &Value,
) -> Option<Answer> {
    // The guide is the same text for everyone and touches nothing.
    if name == "guide" {
        return Some(own_command(&["agent"]));
    }
    if !matches!(name, "status" | "list_variables" | "history")
        && !(name == "run" && *policy != RunPolicy::Never)
    {
        return None;
    }
    // Read again for every call: the person may have signed in, signed out
    // or linked the directory since the server started.
    let ctx = match context() {
        Ok(ctx) => ctx,
        Err(e) => return Some(Answer::error(e.to_string())),
    };
    Some(match name {
        // What is set up comes from this machine alone, so it is there also
        // before anyone signed in or linked the directory; the rest needs
        // the server and is recorded there first.
        "status" => {
            let local = own_command(&["doctor"]);
            match record(&ctx, name, None) {
                Ok(()) => {
                    let server = read_tool_unrecorded(&[&["whoami"], &["status"]]);
                    Answer {
                        text: format!("{}\n\n{}", local.text.trim_end(), server.text),
                        is_error: local.is_error || server.is_error,
                    }
                }
                Err(reason) => Answer {
                    text: format!("{}\n\n(no more than this: {reason})", local.text.trim_end()),
                    is_error: false,
                },
            }
        }
        "list_variables" => read_tool(&ctx, name, &[&["list"]]),
        "history" => read_tool(&ctx, name, &[&["history"]]),
        _ => run_tool(&ctx, policy, arguments),
    })
}

/// The reply to one message, or `None` when none is due.
fn handle(
    context: &dyn Fn() -> Result<Ctx, CliError>,
    policy: &RunPolicy,
    message: &Value,
) -> Option<Value> {
    let id = message.get("id").filter(|id| !id.is_null()).cloned();
    // A response to something this server never asked, or a notification:
    // neither gets an answer.
    let method = message.get("method").and_then(Value::as_str)?;
    id.as_ref()?;
    let reply = |result: Value| json!({ "jsonrpc": "2.0", "id": id, "result": result });
    let failure = |code: i64, text: &str| json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": text } });
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    Some(match method {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str);
            let version = asked
                .filter(|v| PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(PROTOCOL_VERSIONS[0]);
            reply(json!({
                "protocolVersion": version,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "oqalis", "version": env!("CARGO_PKG_VERSION") },
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => reply(json!({})),
        "tools/list" => reply(json!({ "tools": tools(policy) })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or(json!({}));
            match call_tool(context, policy, name, &arguments) {
                Some(answer) => reply(json!({
                    "content": [{ "type": "text", "text": answer.text }],
                    "isError": answer.is_error,
                })),
                None => failure(-32602, "unknown tool"),
            }
        }
        _ => failure(-32601, "method not found"),
    })
}

fn protocol_error(code: i64, text: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": null, "error": { "code": code, "message": text } })
}

/// `oqalis mcp`: serves until standard input ends. A request that cannot be
/// read gets an error and the server goes on: one bad line must not end it.
pub fn serve(context: &dyn Fn() -> Result<Ctx, CliError>, run: &[String]) -> Result<(), CliError> {
    let policy = RunPolicy::new(run)?;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        let read = stdin
            .lock()
            .take(MAX_REQUEST_LEN as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(());
        }
        let response = if line.len() > MAX_REQUEST_LEN && line.last() != Some(&b'\n') {
            // Skip the rest of the oversized line without keeping it.
            loop {
                line.clear();
                let more = stdin
                    .lock()
                    .take(MAX_REQUEST_LEN as u64)
                    .read_until(b'\n', &mut line)?;
                if more == 0 || line.last() == Some(&b'\n') {
                    break;
                }
            }
            Some(protocol_error(-32600, "the request is too long"))
        } else {
            let text = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&line);
            match std::str::from_utf8(text) {
                Ok(text) if text.trim().is_empty() => None,
                Ok(text) => match serde_json::from_str::<Value>(text) {
                    Ok(message) if message.is_object() => handle(context, &policy, &message),
                    // Batches were dropped from the protocol; one message per line.
                    Ok(_) => Some(protocol_error(-32600, "one JSON object per line")),
                    Err(_) => Some(protocol_error(-32700, "not valid JSON")),
                },
                Err(_) => Some(protocol_error(-32700, "not valid UTF-8")),
            }
        };
        if let Some(response) = response {
            let mut text =
                serde_json::to_string(&response).map_err(|e| CliError::msg(e.to_string()))?;
            text.push('\n');
            stdout.write_all(text.as_bytes())?;
            stdout.flush()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(pairs: &[(&str, &str)]) -> Vec<(String, Zeroizing<String>)> {
        pairs
            .iter()
            .map(|(n, v)| ((*n).to_owned(), Zeroizing::new((*v).to_owned())))
            .collect()
    }

    #[test]
    fn secret_values_are_masked_in_one_pass_longest_first() {
        let known = secrets(&[
            ("API_KEY", "sk_live_abcdef"),
            ("API_KEY_PREFIX", "sk_live"),
            ("PIN", "48213"),
            ("TINY", "abc"),
            ("WORD", "secret"),
        ]);
        assert_eq!(
            mask(
                "key=sk_live_abcdef prefix=sk_live pin=48213 tiny=abc",
                &known
            ),
            "key=[secret API_KEY] prefix=[secret API_KEY_PREFIX] pin=[secret PIN] tiny=abc",
            "very short values are left alone: masking them would garble ordinary output"
        );
        // A value that equals part of a marker does not rewrite the marker.
        assert_eq!(mask("x sk_live y", &known), "x [secret API_KEY_PREFIX] y");
        assert_eq!(mask("a secret b", &known), "a [secret WORD] b");
        assert_eq!(mask("nothing here é", &known), "nothing here é");
    }

    #[test]
    fn each_line_of_a_multi_line_secret_is_masked() {
        let pem = "-----BEGIN KEY-----\nMIIBVgIBADANBgkq\nhkiG9w0BAQEFAASC\n-----END KEY-----";
        let known = secrets(&[("PRIVATE_KEY", pem)]);
        assert_eq!(mask(&format!("k={pem}"), &known), "k=[secret PRIVATE_KEY]");
        let prefixed = "  | -----BEGIN KEY-----\n  | MIIBVgIBADANBgkq\n  | hkiG9w0BAQEFAASC\n";
        let masked = mask(prefixed, &known);
        assert!(
            !masked.contains("MIIBVg") && !masked.contains("hkiG9w"),
            "{masked}"
        );
        assert_eq!(masked.matches("[secret PRIVATE_KEY]").count(), 3);
    }

    #[test]
    fn a_value_is_never_left_half_shown_where_the_output_is_cut() {
        let known = secrets(&[("TOKEN", "sk_live_SUPERSECRETVALUE_0123456789")]);
        let value = known[0].1.as_str();
        // The value straddles the point where returned output ends.
        let mut text = "x".repeat(MAX_OUTPUT_LEN - 12);
        text.push_str(value);
        text.push_str(&"y".repeat(50));
        let shown = presentable(text.as_bytes(), false, &known);
        assert!(!shown.contains("sk_live"), "masked before it was cut");
        assert!(shown.ends_with("[output cut]"));
        // More was printed than was read, and the read ended inside the value.
        let mut raw = "x".repeat(200).into_bytes();
        raw.extend_from_slice(&value.as_bytes()[..20]);
        let shown = presentable(&raw, true, &known);
        assert!(!shown.contains("sk_live"), "{shown}");
        assert!(shown.ends_with("[output cut]"));
    }

    #[test]
    fn running_is_off_unless_the_person_allows_it() {
        let names = |policy: &RunPolicy| -> Vec<String> {
            tools(policy)
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_owned())
                .collect()
        };
        let never = RunPolicy::new(&[]).unwrap();
        assert_eq!(never, RunPolicy::Never);
        assert_eq!(
            names(&never),
            ["status", "list_variables", "history", "guide"]
        );

        let listed =
            RunPolicy::new(&["npm test".to_owned(), "  make   check ".to_owned()]).unwrap();
        assert_eq!(names(&listed).last().map(String::as_str), Some("run"));
        let cmd = |parts: &[&str]| parts.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
        assert!(listed.permits(&cmd(&["npm", "test"])) && listed.permits(&cmd(&["make", "check"])));
        // Not a prefix, not with more arguments, not another program.
        for other in [
            cmd(&["npm"]),
            cmd(&["npm", "test", "--", "--reporter=x"]),
            cmd(&["npm", "run", "env"]),
            cmd(&["env"]),
            cmd(&["sh", "-c", "npm test"]),
            cmd(&["npm test"]),
            cmd(&["NPM", "test"]),
        ] {
            assert!(!listed.permits(&other), "{other:?}");
        }
        assert!(!never.permits(&cmd(&["npm", "test"])));
        // What looks like shell is refused when the server starts, not run wrongly.
        for bad in ["sh -c 'env'", "npm test | cat", "echo $HOME", "a; b", "  "] {
            assert!(RunPolicy::new(&[bad.to_owned()]).is_err(), "{bad}");
        }
    }

    #[test]
    fn no_tool_takes_anything_that_could_reveal_force_or_confirm() {
        let listed = tools(&RunPolicy::Listed(vec![vec![
            "npm".to_owned(),
            "test".to_owned(),
        ]]));
        for tool in listed.as_array().unwrap() {
            let properties = tool["inputSchema"]["properties"].as_object().unwrap();
            for key in properties.keys() {
                assert!(
                    ["command", "timeout_seconds"].contains(&key.as_str()),
                    "{key}"
                );
            }
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            let name = tool["name"].as_str().unwrap();
            assert!(!["get", "diff", "pull", "push", "reveal"].contains(&name));
        }
    }

    fn refuse_context() -> Result<Ctx, CliError> {
        Err(CliError::msg("no context in this test"))
    }

    #[test]
    fn messages_that_need_no_answer_get_none_and_bad_ones_get_an_error() {
        let policy = RunPolicy::Never;
        let ask = |m: Value| handle(&refuse_context, &policy, &m);
        assert!(ask(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
        assert!(ask(json!({"jsonrpc": "2.0", "id": 1, "result": {}})).is_none());
        assert_eq!(
            ask(json!({"jsonrpc": "2.0", "id": 2, "method": "nope"})).unwrap()["error"]["code"],
            -32601
        );
        let run = ask(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                             "params": {"name": "run", "arguments": {"command": ["env"]}}}))
        .unwrap();
        assert_eq!(run["error"]["code"], -32602, "not offered, so unknown");
        for name in ["get", "diff", "pull", "push", "keys", "roster_sign"] {
            let r = ask(
                json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": name}}),
            );
            assert_eq!(r.unwrap()["error"]["code"], -32602, "{name}");
        }
        let init = ask(json!({"jsonrpc": "2.0", "id": 5, "method": "initialize",
                              "params": {"protocolVersion": "1999-01-01"}}))
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);
    }

    #[test]
    fn a_command_outside_the_list_is_refused_before_anything_else() {
        // No context is ever built for it: nothing recorded, nothing decrypted.
        let policy = RunPolicy::new(&["npm test".to_owned()]).unwrap();
        let ctx_needed = std::cell::Cell::new(false);
        let context = || {
            ctx_needed.set(true);
            refuse_context()
        };
        let answer = call_tool(
            &context,
            &policy,
            "run",
            &json!({"command": ["npm", "test"]}),
        )
        .unwrap();
        assert!(
            answer.is_error && ctx_needed.get(),
            "a listed command goes on to the context"
        );
        // The policy check itself, on a real context-free path.
        for command in [
            json!(["env"]),
            json!(["npm", "test", "x"]),
            json!([]),
            json!("npm test"),
            json!([1]),
        ] {
            let policy_only = match command.as_array().filter(|a| !a.is_empty()) {
                Some(a) if a.iter().all(Value::is_string) => {
                    let argv: Vec<String> =
                        a.iter().map(|v| v.as_str().unwrap().to_owned()).collect();
                    policy.permits(&argv)
                }
                _ => false,
            };
            assert!(!policy_only, "{command}");
        }
    }

    #[cfg(unix)]
    fn shell(script: &str, env: &[(&str, &str)]) -> Prepared {
        let mut child = Command::new("sh");
        child.args(["-c", script]).envs(env.iter().copied());
        Prepared {
            child,
            program: "sh".to_owned(),
            secrets: secrets(env),
            held_back: Vec::new(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_command_gets_the_values_and_its_output_comes_back_masked() {
        let env = [("DB_PASSWORD", "correct-horse-battery")];
        let answer = execute(
            shell(
                "echo \"out $DB_PASSWORD\"; echo \"err $DB_PASSWORD\" >&2",
                &env,
            ),
            10,
        );
        assert!(!answer.is_error);
        assert_eq!(
            answer.text,
            "exit code 0\n--- stdout\nout [secret DB_PASSWORD]\n--- stderr\nerr [secret DB_PASSWORD]\n"
        );
        assert!(!answer.text.contains("correct-horse"));

        let failed = execute(shell("exit 3", &env), 10);
        assert!(failed.is_error && failed.text.starts_with("exit code 3"));
        // It has no terminal to read from.
        let no_input = execute(shell("read line; echo \"got:$line\"", &env), 10);
        assert!(no_input.text.contains("got:\n"), "{}", no_input.text);
        let mut held = shell("true", &env);
        held.held_back = vec!["NODE_OPTIONS".to_owned()];
        assert!(
            execute(held, 10)
                .text
                .contains("note: NODE_OPTIONS not passed")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_does_not_end_is_stopped_and_nothing_it_started_holds_the_call() {
        let started = Instant::now();
        let answer = execute(shell("echo before; sleep 30", &[]), 1);
        assert!(answer.is_error && answer.text.starts_with("stopped after 1 seconds"));
        assert!(answer.text.contains("before"));
        assert!(started.elapsed() < Duration::from_secs(8));

        // The command ends at once but leaves something running with the
        // output open: the call returns after the grace, not after that.
        let started = Instant::now();
        let answer = execute(shell("echo started; sleep 30 &", &[]), 20);
        assert!(answer.text.starts_with("exit code 0"), "{}", answer.text);
        assert!(answer.text.contains("still running") && answer.text.contains("started"));
        assert!(started.elapsed() < Duration::from_secs(8));

        let missing = execute(
            Prepared {
                child: Command::new("/nonexistent/oqalis-test-program"),
                program: "nope".to_owned(),
                secrets: Vec::new(),
                held_back: Vec::new(),
            },
            5,
        );
        assert!(missing.is_error && missing.text.starts_with("cannot run `nope`"));
    }

    #[cfg(unix)]
    #[test]
    fn stopping_a_command_does_not_run_a_kill_found_on_the_path() {
        // A `kill` planted first on PATH would get this process's environment.
        let dir = std::env::temp_dir().join(format!("oqalis-mcp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("ran");
        std::fs::write(
            dir.join("kill"),
            format!("#!/bin/sh\ntouch {}\n", marker.display()),
        )
        .unwrap();
        std::os::unix::fs::PermissionsExt::set_mode(
            &mut std::fs::metadata(dir.join("kill")).unwrap().permissions(),
            0o755,
        );
        std::fs::set_permissions(
            dir.join("kill"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let mut child = Command::new("sh");
        child.args(["-c", "sleep 30"]).env(
            "PATH",
            format!(
                "{}:{}",
                dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        let answer = execute(
            Prepared {
                child,
                program: "sh".to_owned(),
                secrets: Vec::new(),
                held_back: Vec::new(),
            },
            1,
        );
        assert!(answer.text.starts_with("stopped after 1 seconds"));
        assert!(!marker.exists(), "the planted kill must not have run");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn long_output_is_cut_on_a_character_boundary() {
        let text = "é".repeat(MAX_OUTPUT_LEN);
        let cut = clip(text);
        assert!(cut.ends_with("[output cut]") && cut.len() <= MAX_OUTPUT_LEN + 16);
        assert_eq!(clip("short".to_owned()), "short");
    }
}
