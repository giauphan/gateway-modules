//! Domain Policy Guard: Strict allowlist + zero-shell direct-exec parser for `agy_run_command`.
//!
//! Never spawns `sh` or `bash` — parses a single command into `(program, args)`,
//! rejects shell metacharacters (`;`, `|`, `&`, `` ` ``, `$(`, `>`, `<`, `\n`),
//! enforces a fail-closed binary & subcommand allowlist matching `settings.json`,
//! and blocks arguments referencing protected credential paths.

use crate::domain::DomainError;

pub const MAX_COMMAND_BYTES: usize = 4096;
pub const DEFAULT_CMD_TIMEOUT_SEC: u64 = 60;
pub const MIN_CMD_TIMEOUT_SEC: u64 = 5;
pub const MAX_CMD_TIMEOUT_SEC: u64 = 180;

const ALLOWED_DIRECT_BINARIES: [&str; 24] = [
    "rustc",
    "rustup",
    "rustfmt",
    "pytest",
    "npm",
    "pnpm",
    "yarn",
    "go",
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
    "find",
    "grep",
    "file",
    "sha256sum",
    "echo",
    "mkdir",
];

const ALLOWED_GIT_SUBCOMMANDS: [&str; 16] = [
    "status",
    "diff",
    "log",
    "show",
    "branch",
    "rev-parse",
    "ls-files",
    "check-ignore",
    "fetch",
    "pull",
    "push",
    "add",
    "commit",
    "switch",
    "checkout",
    "worktree",
];

const BLOCKED_ARG_SUBSTRINGS: [&str; 9] = [
    ".ssh",
    ".aws",
    ".gemini",
    ".cloudflared",
    "agy-mcp-bridge",
    "secret.key",
    "cert.pem",
    "/etc/shadow",
    "/etc/passwd",
];

/// Parsed, allowlist-approved command ready for direct `Command::new(program).args(args)` exec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedCommand {
    pub program: String,
    pub args: Vec<String>,
}

/// Parses and validates a single command against the strict fail-closed allowlist.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if the command uses shell operators,
/// is not on the allowlist, uses a disallowed subcommand, or references secret paths.
pub fn parse_and_approve_command(raw: &str) -> Result<ApprovedCommand, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::InvalidParam(
            "'command' must be a non-empty string".to_string(),
        ));
    }
    if trimmed.len() > MAX_COMMAND_BYTES {
        return Err(DomainError::InvalidParam(format!(
            "'command' exceeds maximum length of {MAX_COMMAND_BYTES} bytes"
        )));
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(DomainError::InvalidParam(
            "'command' must be a single line without control characters".to_string(),
        ));
    }

    let tokens = split_argv_no_shell(trimmed)?;
    let Some((first, rest)) = tokens.split_first() else {
        return Err(DomainError::InvalidParam(
            "'command' must contain an executable name".to_string(),
        ));
    };

    if first.contains('/') || first.contains('\\') {
        return Err(DomainError::InvalidParam(format!(
            "Command '{first}' must be a bare allowlisted binary name (no paths)"
        )));
    }

    for arg in rest {
        let lower = arg.to_ascii_lowercase();
        for blocked in BLOCKED_ARG_SUBSTRINGS {
            if lower.contains(blocked) {
                return Err(DomainError::InvalidParam(format!(
                    "Argument blocked by security policy (references '{blocked}')"
                )));
            }
        }
    }

    approve_binary_and_subcommand(first, rest)?;

    Ok(ApprovedCommand {
        program: first.clone(),
        args: rest.to_vec(),
    })
}

fn approve_binary_and_subcommand(program: &str, args: &[String]) -> Result<(), DomainError> {
    if ALLOWED_DIRECT_BINARIES.contains(&program) {
        return Ok(());
    }

    match program {
        "cargo" => {
            if args.first().is_some_and(|s| s == "publish" || s == "login") {
                return Err(DomainError::InvalidParam(
                    "cargo publish/login is blocked by security policy".to_string(),
                ));
            }
            Ok(())
        }
        "git" => approve_git_subcommand(args),
        "python3" => {
            let ok = match args {
                [flag] if flag == "--version" || flag == "-V" => true,
                [m, mod_name, ..]
                    if m == "-m"
                        && matches!(
                            mod_name.as_str(),
                            "pytest" | "unittest" | "py_compile" | "json.tool"
                        ) =>
                {
                    true
                }
                _ => false,
            };
            if !ok {
                return Err(DomainError::InvalidParam(
                    "python3 is restricted to --version or -m pytest|unittest|py_compile|json.tool"
                        .to_string(),
                ));
            }
            Ok(())
        }
        "gh" => approve_gh_subcommand(args),
        other => Err(DomainError::InvalidParam(format!(
            "Command '{other}' is not in the allowlist (allowed: cargo, rustc, rustup, rustfmt, git [safe subcommands incl. non-force push/pull/checkout/worktree], pytest, python3 [-m pytest/unittest], npm, pnpm, yarn, go, gh [run/pr/issue + pr create/merge], rg, fd, jq, ls, pwd, wc, stat, head, tail, cat, find, grep, file, sha256sum, echo, mkdir)"
        ))),
    }
}

fn approve_git_subcommand(args: &[String]) -> Result<(), DomainError> {
    let sub = args.first().map_or("", String::as_str);
    if !ALLOWED_GIT_SUBCOMMANDS.contains(&sub) {
        return Err(DomainError::InvalidParam(format!(
            "git subcommand '{sub}' is not allowed (allowed: {})",
            ALLOWED_GIT_SUBCOMMANDS.join(", ")
        )));
    }
    let rest = &args[1..];
    match sub {
        "push" => {
            for arg in rest {
                if arg == "-f"
                    || arg == "--force"
                    || arg == "--force-with-lease"
                    || arg.starts_with("--force-with-lease=")
                    || arg == "--force-if-includes"
                    || arg == "--mirror"
                    || arg.starts_with('+')
                {
                    return Err(DomainError::InvalidParam(format!(
                        "git push flag/refspec '{arg}' is blocked by security policy (force-push is disallowed)"
                    )));
                }
            }
        }
        "checkout" if rest.iter().any(|a| a == "--") => {
            return Err(DomainError::InvalidParam(
                "git checkout -- is blocked by security policy (use branch checkout only)"
                    .to_string(),
            ));
        }
        _ => {}
    }
    Ok(())
}

fn approve_gh_subcommand(args: &[String]) -> Result<(), DomainError> {
    let ok = matches!(
        args,
        [a, b, ..]
            if matches!(
                (a.as_str(), b.as_str()),
                ("run" | "issue", "view" | "list")
                    | ("pr", "view" | "list" | "checks" | "create" | "merge" | "edit" | "comment")
            )
    );
    if !ok {
        return Err(DomainError::InvalidParam(
            "gh is restricted to run/issue view|list and pr view|list|checks|create|merge|edit|comment"
                .to_string(),
        ));
    }
    if args.get(1).is_some_and(|s| s == "merge") && args.iter().any(|a| a == "--admin") {
        return Err(DomainError::InvalidParam(
            "gh pr merge --admin is blocked by security policy".to_string(),
        ));
    }
    Ok(())
}

/// Splits a command line into argv tokens while strictly rejecting unquoted shell
/// metacharacters (`;`, `|`, `&`, `` ` ``, `>`, `<`, `$(`).
fn split_argv_no_shell(input: &str) -> Result<Vec<String>, DomainError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                '`' => {
                    return Err(DomainError::InvalidParam(
                        "Shell backtick substitution is not allowed".to_string(),
                    ));
                }
                '$' if chars.peek() == Some(&'(') => {
                    return Err(DomainError::InvalidParam(
                        "Shell command substitution '$(' is not allowed".to_string(),
                    ));
                }
                other => current.push(other),
            }
            continue;
        }

        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            ';' | '|' | '&' | '`' | '>' | '<' => {
                return Err(DomainError::InvalidParam(format!(
                    "Shell operator '{ch}' is not allowed in restricted command mode"
                )));
            }
            '$' if chars.peek() == Some(&'(') => {
                return Err(DomainError::InvalidParam(
                    "Shell command substitution '$(' is not allowed".to_string(),
                ));
            }
            c if c.is_ascii_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            other => current.push(other),
        }
    }

    if in_single || in_double {
        return Err(DomainError::InvalidParam(
            "Unterminated quote in command".to_string(),
        ));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}
