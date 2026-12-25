//! Strictly Read-Only Command Policy Guard for `agy_run_readonly_command`.
//!
//! Separated from `agy_run_command` so MCP clients (such as Gemini Web) can auto-approve
//! read-only inspection queries (`readOnlyHint: true`) while keeping confirmation prompts
//! on mutating commands (`git push`, `gh pr merge`, `gh run rerun`, builds, etc.).

use crate::cmd_guard::{approve_find_args, validate_and_split_command, ApprovedCommand};
use crate::domain::DomainError;

const ALLOWED_READONLY_BINARIES: [&str; 13] = [
    "rg",
    "fd",
    "jq",
    "ls",
    "pwd",
    "wc",
    "stat",
    "head",
    "tail",
    "cat",
    "grep",
    "file",
    "sha256sum",
];

const ALLOWED_READONLY_GIT_SUBCOMMANDS: [&str; 7] = [
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "ls-files",
    "check-ignore",
];

/// Parses and validates a command against the strictly read-only inspection allowlist.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if the command uses shell operators, references
/// secret paths, is not in the read-only allowlist, or passes mutating/output flags.
pub fn parse_and_approve_readonly_command(raw: &str) -> Result<ApprovedCommand, DomainError> {
    let (program, args) = validate_and_split_command(raw)?;
    approve_readonly_binary(&program, &args)?;
    Ok(ApprovedCommand { program, args })
}

fn approve_readonly_binary(program: &str, args: &[String]) -> Result<(), DomainError> {
    if ALLOWED_READONLY_BINARIES.contains(&program) {
        return Ok(());
    }
    match program {
        "find" => approve_find_args(args),
        "git" => approve_readonly_git(args),
        "gh" => approve_readonly_gh(args),
        other => Err(DomainError::InvalidParam(format!(
            "Command '{other}' is not allowed in agy_run_readonly_command (strictly read-only: gh run|issue|release view|list, gh pr view|list|checks, git status|diff|log|show|rev-parse|ls-files|check-ignore|branch --list/--show-current, rg, fd, jq, ls, pwd, wc, stat, head, tail, cat, find [read-only], grep, file, sha256sum). Use agy_run_command for mutating commands."
        ))),
    }
}

fn approve_readonly_git(args: &[String]) -> Result<(), DomainError> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(DomainError::InvalidParam(
            "git requires a read-only subcommand".to_string(),
        ));
    };
    if rest
        .iter()
        .any(|a| a == "--output" || a.starts_with("--output=") || a == "--ext-diff")
    {
        return Err(DomainError::InvalidParam(
            "git --output / --ext-diff is blocked in agy_run_readonly_command".to_string(),
        ));
    }
    if ALLOWED_READONLY_GIT_SUBCOMMANDS.contains(&sub.as_str()) {
        return Ok(());
    }
    if sub == "branch" {
        return approve_readonly_git_branch(rest);
    }
    Err(DomainError::InvalidParam(format!(
        "git subcommand '{sub}' is not allowed in agy_run_readonly_command (allowed: {}, branch [read-only])",
        ALLOWED_READONLY_GIT_SUBCOMMANDS.join(", ")
    )))
}

fn approve_readonly_git_branch(args: &[String]) -> Result<(), DomainError> {
    for arg in args {
        let ok = matches!(
            arg.as_str(),
            "--list"
                | "-l"
                | "--show-current"
                | "-a"
                | "--all"
                | "-r"
                | "--remotes"
                | "-v"
                | "-vv"
                | "--verbose"
                | "--no-color"
                | "--merged"
                | "--no-merged"
        ) || arg.starts_with("--contains")
            || arg.starts_with("--points-at")
            || arg.starts_with("--sort=");
        if !ok {
            return Err(DomainError::InvalidParam(format!(
                "git branch argument '{arg}' is not allowed in agy_run_readonly_command (listing flags only)"
            )));
        }
    }
    Ok(())
}

fn approve_readonly_gh(args: &[String]) -> Result<(), DomainError> {
    let ok = matches!(
        args,
        [a, b, ..]
            if matches!(
                (a.as_str(), b.as_str()),
                ("run" | "issue" | "release", "view" | "list")
                    | ("pr", "view" | "list" | "checks")
            )
    );
    if !ok {
        return Err(DomainError::InvalidParam(
            "gh in agy_run_readonly_command is restricted to run|issue|release view|list and pr view|list|checks (use agy_run_command for rerun/create/merge/edit/comment)"
                .to_string(),
        ));
    }
    Ok(())
}
