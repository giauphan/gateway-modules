//! Security guards, file writer, command allowlist, SSH upload, and cleanup integration tests.

mod common;

use common::{make_temp_dir, make_test_config, MockRunner};
use mcp_connect_gemini_web::cmd_guard::parse_and_approve_command;
use mcp_connect_gemini_web::domain::CommandOutput;
use mcp_connect_gemini_web::runner::SystemCommandRunner;
use mcp_connect_gemini_web::service::BridgeService;
use serde_json::json;
use std::sync::Arc;

#[test]
fn agy_write_files_creates_nested_folder_and_blocks_traversal() {
    let root = make_temp_dir("write_files");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "wf-test-secret-0123456789".to_string(),
        runner,
    );

    // 1. Dry-run validates without creating files
    let dry_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "agy_write_files",
                "arguments": {
                    "workdir": "new-app",
                    "create_workdir": true,
                    "dry_run": true,
                    "files": [
                        { "path": "src/main.rs", "content": "fn main() {}\n" }
                    ]
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(dry_resp["result"]["isError"], false);
    assert!(!root.join("new-app").exists());

    // 2. Real batch write (UTF-8 + base64 + executable)
    let write_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "agy_write_files",
                "arguments": {
                    "workdir": "new-app",
                    "create_workdir": true,
                    "files": [
                        { "path": "src/main.rs", "content": "fn main() { println!(\"hi\"); }\n" },
                        { "path": "bin/run.sh", "content": "IyEvYmluL3NoCmVjaG8gb2sK", "encoding": "base64", "executable": true }
                    ]
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(write_resp["result"]["isError"], false);
    assert_eq!(
        std::fs::read_to_string(root.join("new-app/src/main.rs")).unwrap_or_default(),
        "fn main() { println!(\"hi\"); }\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("new-app/bin/run.sh")).unwrap_or_default(),
        "#!/bin/sh\necho ok\n"
    );

    // 3. Reject path traversal and protected .git / .ssh segments (all-or-nothing)
    let bad_trav = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "agy_write_files",
                "arguments": {
                    "workdir": "new-app",
                    "files": [
                        { "path": "../escape.txt", "content": "nope" }
                    ]
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(bad_trav["error"]["code"], -32602);

    let bad_git = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "agy_write_files",
                "arguments": {
                    "workdir": "new-app",
                    "files": [
                        { "path": ".git/config", "content": "nope" }
                    ]
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(bad_git["error"]["code"], -32602);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_run_command_executes_and_blocks_dangerous_commands() {
    let root = make_temp_dir("run_cmd");
    let runner = Arc::new(SystemCommandRunner::new());
    let service = BridgeService::new(
        make_test_config(&root, false),
        "cmd-test-secret-0123456789".to_string(),
        runner,
    );

    // 1. Safe real command succeeds
    let ok_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "agy_run_command",
                "arguments": { "command": "echo hello-vps-123" }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ok_resp["result"]["isError"], false);
    assert!(ok_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("hello-vps-123"));

    // 1b. Safe non-force git push/pull/checkout/worktree and gh pr create/merge are approved
    for allowed in [
        "git push -u origin feat/my-branch",
        "git pull --ff-only origin main",
        "git checkout main",
        "git worktree list",
        "git tag v0.16.8",
        "find . -maxdepth 2 -name '*.rs'",
        "gh pr create --fill",
        "gh pr merge --merge --delete-branch",
        "gh run rerun 51242755979 --failed",
        "gh run rerun 51110475385",
    ] {
        assert!(
            parse_and_approve_command(allowed).is_ok(),
            "expected allowed command: {allowed}"
        );
    }

    // 2. Non-allowlisted binaries, shell operators, force-push, disallowed subcommands, and secret paths are blocked
    for blocked in [
        "sudo ls",
        "rm -rf /",
        "bash -c 'echo hi'",
        "curl https://example.com",
        "echo ok && ls",
        "echo ok | cat",
        "echo $(whoami)",
        "git push --force origin main",
        "git push -f origin main",
        "git push --force-with-lease origin feat/x",
        "git push origin +main",
        "git checkout -- README.md",
        "git reset --hard",
        "git tag -d v0.16.8",
        "gh pr merge --admin 68",
        "gh run cancel 51242755979",
        "gh run delete 51242755979",
        "gh issue rerun 1",
        "cargo publish",
        "python3 -c 'import os'",
        "cat ~/.ssh/id_rsa",
        "cat ~/.config/agy-mcp-bridge/secret.key",
        "cat config.json",
        "cat .env",
        "find . -exec sh -c id \\;",
        "find . -delete",
    ] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "agy_run_command",
                    "arguments": { "command": blocked }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked command: {blocked}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_ssh_exec_enforces_host_allowlist_and_command_guard() {
    let root = make_temp_dir("ssh_exec");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "ssh-test-secret-0123456789".to_string(),
        Arc::clone(&runner),
    );

    // 1. Allowlisted host + safe deploy command succeeds and passes BatchMode=yes
    let ok_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "agy_ssh_exec",
                "arguments": {
                    "host": "sandbox-video",
                    "command": "cd ~/toolcase-gateway && git status -sb"
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ok_resp["result"]["isError"], false);
    let args = runner.last_args();
    assert_eq!(args.first().map(String::as_str), Some("ssh"));
    assert!(args.contains(&"BatchMode=yes".to_string()));
    assert!(args.contains(&"sandbox-video".to_string()));

    // 2. Non-allowlisted host is rejected
    let bad_host = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "agy_ssh_exec",
                "arguments": { "host": "unknown-box", "command": "hostname" }
            }
        }))
        .unwrap_or_default();
    assert_eq!(bad_host["error"]["code"], -32602);

    // 3. Dangerous remote commands are rejected
    for blocked in [
        "sudo systemctl restart gw",
        "rm -rf /",
        "cat ~/.ssh/id_rsa",
        "git push --force origin main",
    ] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {
                    "name": "agy_ssh_exec",
                    "arguments": { "host": "sandbox-video", "command": blocked }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked remote command: {blocked}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_cleanup_removes_temp_files_atomically_installs_and_blocks_protected_paths() {
    let root = make_temp_dir("cleanup");
    let junk_file = root.join("file-clear.sh");
    let src_bin = root.join("new-bin");
    let dst_bin = root.join("live-bin");
    let repo_dir = root.join("my-repo");
    let _ = std::fs::write(&junk_file, "echo temp\n");
    let _ = std::fs::write(&src_bin, b"new-binary-payload");
    let _ = std::fs::write(&dst_bin, b"old-binary-payload");
    let _ = std::fs::create_dir_all(repo_dir.join(".git"));

    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "cleanup-test-secret-0123456789".to_string(),
        runner,
    );

    // 1. dry_run previews removal + reload without touching disk
    let dry_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "agy_cleanup",
                "arguments": {
                    "dry_run": true,
                    "remove_paths": ["file-clear.sh"],
                    "reload_bridge": true
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(dry_resp["result"]["isError"], false);
    assert!(junk_file.exists());

    // 2. Real cleanup removes junk file and atomically swaps binary
    let run_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "agy_cleanup",
                "arguments": {
                    "remove_paths": ["file-clear.sh"],
                    "prune_worktrees": true,
                    "atomic_install_binary": {
                        "src": "new-bin",
                        "dst": "live-bin"
                    }
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(run_resp["result"]["isError"], false);
    assert!(!junk_file.exists());
    assert_eq!(
        std::fs::read(&dst_bin).unwrap_or_default(),
        b"new-binary-payload"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_cleanup_blocks_tracked_files_protected_paths_and_install_targets() {
    let root = make_temp_dir("cleanup_blocks");
    let src_bin = root.join("new-bin");
    let repo_dir = root.join("my-repo");
    let _ = std::fs::write(&src_bin, b"new-binary-payload");
    let _ = std::fs::create_dir_all(repo_dir.join(".git"));
    let tracked_file = repo_dir.join("tracked.rs");
    let _ = std::fs::write(&tracked_file, "fn main() {}\n");
    let db_file = root.join("prod.sqlite3");
    let _ = std::fs::write(&db_file, b"sqlite");
    let env_file = root.join(".env.local");
    let _ = std::fs::write(&env_file, "SECRET=1\n");

    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "cleanup-block-secret-0123456789".to_string(),
        runner,
    );

    for blocked in [
        "my-repo",
        "my-repo/tracked.rs",
        ".git/config",
        "../escape",
        "config.json",
        "prod.sqlite3",
        ".env.local",
        "Cargo.toml",
        "/tmp/not-a-safe-prefix-file",
    ] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "agy_cleanup",
                    "arguments": { "remove_paths": [blocked] }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked cleanup path: {blocked}"
        );
    }

    // 4. Blocks atomic_install_binary into protected dotfiles or .git/hooks
    for bad_dst in [".bashrc", "my-repo/.git/hooks/pre-commit", "config.json"] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 43,
                "method": "tools/call",
                "params": {
                    "name": "agy_cleanup",
                    "arguments": {
                        "atomic_install_binary": {
                            "src": "new-bin",
                            "dst": bad_dst
                        }
                    }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked install dst: {bad_dst}"
        );
    }

    // 5. Blocks reload_bridge when not running in standalone --serve HTTP daemon mode
    let reload_stdio = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 44,
            "method": "tools/call",
            "params": {
                "name": "agy_cleanup",
                "arguments": { "reload_bridge": true }
            }
        }))
        .unwrap_or_default();
    assert_eq!(reload_stdio["error"]["code"], -32602);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_write_files_blocks_dotfiles_and_dangling_symlinks() {
    let root = make_temp_dir("write_files_security");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "wf-sec-secret-0123456789".to_string(),
        runner,
    );

    for bad_write in [".bashrc", "config.json", ".env"] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 45,
                "method": "tools/call",
                "params": {
                    "name": "agy_write_files",
                    "arguments": {
                        "files": [{ "path": bad_write, "content": "nope" }]
                    }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked write_files path: {bad_write}"
        );
    }

    #[cfg(unix)]
    {
        let dangling = root.join("dangling_link.txt");
        let _ = std::os::unix::fs::symlink("/tmp/should_never_be_created_by_mcp.txt", &dangling);
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 46,
                "method": "tools/call",
                "params": {
                    "name": "agy_write_files",
                    "arguments": {
                        "files": [{ "path": "dangling_link.txt", "content": "escape" }]
                    }
                }
            }))
            .unwrap_or_default();
        assert_eq!(resp["error"]["code"], -32602);
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn runner_resolves_toolchains_in_home_cargo_bin_when_missing_from_systemd_path() {
    use mcp_connect_gemini_web::runner::{build_augmented_dev_path, resolve_program_in_path};
    use std::ffi::OsStr;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let fake_home = std::env::temp_dir().join(format!("agy_mcp_path_test_{}", std::process::id()));
    let cargo_bin = fake_home.join(".cargo").join("bin");
    assert!(std::fs::create_dir_all(&cargo_bin).is_ok());
    let fake_cargo = cargo_bin.join("cargo");
    assert!(std::fs::write(&fake_cargo, b"#!/bin/sh\necho ok\n").is_ok());
    #[cfg(unix)]
    {
        if let Ok(meta) = std::fs::metadata(&fake_cargo) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            assert!(std::fs::set_permissions(&fake_cargo, perms).is_ok());
        }
    }

    let augmented = build_augmented_dev_path(Some(OsStr::new("/usr/bin:/bin")), Some(&fake_home));
    let resolved = resolve_program_in_path("cargo", &augmented);
    assert_eq!(resolved, fake_cargo);

    let _ = std::fs::remove_dir_all(&fake_home);
}
