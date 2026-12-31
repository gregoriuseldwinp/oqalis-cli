//! `oqalis agent`: instructions for AI coding assistants. Printed in full, or
//! written as a short block into the project's `AGENTS.md`, so an assistant
//! that opens the repository knows to run things through `oqalis run` and to
//! leave `.env` alone.

use std::path::Path;

use crate::error::CliError;
use crate::link;

/// The full guide, also published as `docs/agents.md`.
const GUIDE: &str = include_str!("../../../../docs/agents.md");

pub(super) const BEGIN: &str = "<!-- oqalis:begin -->";
const END: &str = "<!-- oqalis:end -->";

/// The files assistants read. `AGENTS.md` is the shared one and is created
/// when missing; the others are only updated when the project already has them.
pub(super) const SHARED: &str = "AGENTS.md";
const TOOL_SPECIFIC: &[&str] = &["CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules"];

/// The block for one project. `target` is "project/environment" when linked.
fn block(target: Option<&str>, file: &str) -> String {
    let which = match target {
        Some(t) => format!(" (project and environment `{t}`)"),
        None => String::new(),
    };
    format!(
        "{BEGIN}\n\
         ## Environment variables and secrets (OQALIS)\n\
         \n\
         This project keeps its environment variables in OQALIS{which}, end-to-end encrypted.\n\
         Rules for AI assistants and scripts:\n\
         \n\
         - Run anything that needs the variables with `oqalis run -- <command>`, for example\n\
         \x20 `oqalis run -- npm run dev`. The values go straight into the command; nothing is written to disk.\n\
         - Do not read, print, copy or commit `{file}`, and never put a secret value into code, a commit,\n\
         \x20 a log or the conversation. `oqalis list` shows the names with values masked.\n\
         - Do not invent values. To add or change one, the person edits `{file}` and runs `oqalis push`.\n\
         - `oqalis pull` writes `{file}` for tools that need the file. It must stay in `.gitignore`.\n\
         - If `oqalis` asks a question, or says a person must confirm something (sign-in, vault,\n\
         \x20 a teammate's fingerprint, the membership), stop and ask the person. Never add `--force` or `--yes` yourself.\n\
         - `oqalis agent` prints the full guide: safe commands and what each message means.\n\
         {END}\n"
    )
}

/// `existing` with the block added, or replaced where one already is.
fn with_block(existing: &str, block: &str) -> String {
    if let (Some(start), Some(end)) = (existing.find(BEGIN), existing.find(END))
        && start < end
    {
        let mut after = &existing[end + END.len()..];
        after = after.strip_prefix('\n').unwrap_or(after);
        return format!("{}{block}{after}", &existing[..start]);
    }
    match existing {
        "" => block.to_owned(),
        e if e.ends_with("\n\n") => format!("{e}{block}"),
        e if e.ends_with('\n') => format!("{e}\n{block}"),
        e => format!("{e}\n\n{block}"),
    }
}

/// Writes the block into `name` under `dir`. Never through a symbolic link:
/// the file comes with the repository.
fn write_block(dir: &Path, name: &str, block: &str) -> Result<bool, CliError> {
    link::refuse_symlinks(dir, name).map_err(CliError::msg)?;
    let path = dir.join(name);
    let existing = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(CliError::msg(format!("cannot read {name}: {e}"))),
    };
    let updated = with_block(&existing, block);
    if updated == existing {
        return Ok(false);
    }
    std::fs::write(&path, updated)
        .map_err(|e| CliError::msg(format!("cannot write {name}: {e}")))?;
    Ok(true)
}

/// `oqalis agent [--write]`. Needs no sign-in and makes no request.
pub fn agent(write: bool) -> Result<(), CliError> {
    if !write {
        print!("{GUIDE}");
        return Ok(());
    }
    let cwd = std::env::current_dir()?;
    let linked = link::find(&cwd).map_err(|e| CliError::msg(e.to_string()))?;
    let (dir, target, file) = match &linked {
        Some(l) => (
            l.dir.clone(),
            Some(format!("{}/{}", l.link.project, l.link.environment)),
            l.link.file.clone(),
        ),
        None => (cwd, None, ".env".to_owned()),
    };
    let block = block(target.as_deref(), &file);
    let mut changed = Vec::new();
    if write_block(&dir, SHARED, &block)? {
        changed.push(SHARED);
    }
    for name in TOOL_SPECIFIC {
        if dir.join(name).is_file() && write_block(&dir, name, &block)? {
            changed.push(name);
        }
    }
    if changed.is_empty() {
        eprintln!("The instructions for AI assistants are already up to date.");
    } else {
        eprintln!(
            "Wrote instructions for AI assistants to {}. Commit {}.",
            changed.join(", "),
            if changed.len() == 1 { "it" } else { "them" }
        );
    }
    if linked.is_none() {
        eprintln!(
            "note: this directory is not linked yet; run `oqalis link`, then this command again to name the project."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_block_is_added_once_and_replaced_in_place() {
        let first = block(Some("api/production"), ".env");
        assert!(first.starts_with(BEGIN) && first.trim_end().ends_with(END));
        assert!(first.contains("`api/production`") && first.contains("oqalis run -- <command>"));

        assert_eq!(with_block("", &first), first);
        let added = with_block("# Project\n\nNotes.\n", &first);
        assert_eq!(added, format!("# Project\n\nNotes.\n\n{first}"));
        assert_eq!(
            with_block("# Project", &first),
            format!("# Project\n\n{first}")
        );
        // Writing it again changes nothing.
        assert_eq!(with_block(&added, &first), added);

        // A changed block replaces the old one and keeps what is around it.
        let second = block(Some("api/staging"), "config/.env");
        let around = format!("# Project\n\n{first}\n## More\n");
        let replaced = with_block(&around, &second);
        assert_eq!(replaced, format!("# Project\n\n{second}\n## More\n"));
        assert_eq!(replaced.matches(BEGIN).count(), 1);
        assert!(replaced.contains("`config/.env`") && !replaced.contains("api/production"));
    }

    #[test]
    fn files_are_written_in_place_and_never_through_a_link() {
        let dir = std::env::temp_dir().join(format!("oqalis-agent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = block(None, ".env");
        assert!(write_block(&dir, SHARED, &text).unwrap());
        assert!(
            !write_block(&dir, SHARED, &text).unwrap(),
            "already current"
        );
        assert_eq!(std::fs::read_to_string(dir.join(SHARED)).unwrap(), text);
        #[cfg(unix)]
        {
            let outside = dir.join("outside.md");
            std::fs::write(&outside, "keep").unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("CLAUDE.md")).unwrap();
            assert!(write_block(&dir, "CLAUDE.md", &text).is_err());
            assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_guide_names_the_rules_and_no_reveal_by_default() {
        assert!(GUIDE.contains("oqalis run -- <command>"));
        assert!(GUIDE.contains("Do not pass `--reveal`"));
    }
}
