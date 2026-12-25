//! Domain Policy Guard: Strict allowlist + zero-shell direct-exec parser for `agy_run_command`
//! and facade re-exports for SSH / SCP validation (`ssh`).

mod ssh;

pub use ssh::{
    validate_remote_command, validate_ssh_exec, validate_ssh_host, validate_ssh_upload_pair,
    DEFAULT_SSH_TIMEOUT_SEC, MAX_SSH_COMMAND_BYTES, MAX_SSH_TIMEOUT_SEC,
};

use crate::domain::DomainError;

pub const MAX_COMMAND_BYTES: usize = 4096;
pub const DEFAULT_CMD_TIMEOUT_SEC: u64 = 60;
pub const MIN_CMD_TIMEOUT_SEC: u64 = 5;
pub const MAX_CMD_TIMEOUT_SEC: u64 = 180;

const ALLOWED_DIRECT_BINARIES: [&str; 23] = [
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
    "grep",
    "file",
    "sha256sum",
    "echo",
    "mkdir",
];

const BLOCKED_FIND_FLAGS: [&str; 9] = [
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
];

const ALLOWED_GIT_SUBCOMMANDS: [&str; 17] = [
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
    "tag",
];

const BLOCKED_ARG_SUBSTRINGS: [&str; 11] = [
    ".ssh",
    ".aws",
    ".gemini",
    ".cloudflared",
    "agy-mcp-bridge",
    "secret.key",
    "cert.pem",
    "config.json",
    ".env",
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
    let (program, args) = validate_and_split_command(raw)?;
    approve_binary_and_subcommand(&program, &args)?;
    Ok(ApprovedCommand { program, args })
}

/// Validates framing, length, shell-free tokenization, bare executable name, and secret-path
/// blocking without checking the command allowlist (shared by read-write and read-only guards).
pub(crate) fn validate_and_split_command(raw: &str) -> Result<(String, Vec<String>), DomainError> {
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

    Ok((first.clone(), rest.to_vec()))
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
        "find" => approve_find_args(args),
        "gh" => approve_gh_subcommand(args),
        other => Err(DomainError::InvalidParam(format!(
            "Command '{other}' is not in the allowlist (allowed: cargo, rustc, rustup, rustfmt, git [safe subcommands incl. non-force push/pull/checkout/worktree], pytest, python3 [-m pytest/unittest], npm, pnpm, yarn, go, gh [run view/list/rerun, issue view/list, pr view/list/checks/create/merge/edit/comment, release view/list/create/edit], rg, fd, jq, ls, pwd, wc, stat, head, tail, cat, find, grep, file, sha256sum, echo, mkdir)"
        ))),
    }
}

pub(crate) fn approve_find_args(args: &[String]) -> Result<(), DomainError> {
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        if BLOCKED_FIND_FLAGS.contains(&lower.as_str()) {
            return Err(DomainError::InvalidParam(format!(
                "find flag '{arg}' is blocked by security policy (read-only search only)"
            )));
        }
    }
    Ok(())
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
        "tag" if rest.iter().any(|a| a == "-d" || a == "--delete") => {
            return Err(DomainError::InvalidParam(
                "git tag -d/--delete is blocked by security policy".to_string(),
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
                    | ("run", "rerun")
                    | (
                        "pr",
                        "view" | "list" | "checks" | "create" | "merge" | "edit" | "comment"
                    )
                    | ("release", "view" | "list" | "create" | "edit")
            )
    );
    if !ok {
        return Err(DomainError::InvalidParam(
            "gh is restricted to run view|list|rerun, issue view|list, pr view|list|checks|create|merge|edit|comment, and release view|list|create|edit (delete is disallowed)"
                .to_string(),
        ));
    }
    if args.first().is_some_and(|s| s == "pr")
        && args.get(1).is_some_and(|s| s == "merge")
        && args.iter().any(|a| a == "--admin")
    {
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
