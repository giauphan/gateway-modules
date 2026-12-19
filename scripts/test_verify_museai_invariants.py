"""Unit and repo-wide integration tests for verify_museai_invariants.py."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import unittest

_SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import verify_museai_invariants as vmi  # noqa: E402


class VerifyMuseAiInvariantsTests(unittest.TestCase):
    def test_strip_cfg_test_and_comments_ignores_comments_strings_and_cfg_test(self) -> None:
        sample = """
        pub fn safe_fn(x: Option<i32>) -> i32 {
            // .unwrap() and panic!("ignored")
            let msg = "literal .expect() and todo!()";
            let _ = msg;
            x.unwrap_or(11)
        }
        #[cfg(test)]
        mod tests {
            #[test]
            fn ok_in_test() {
                Some(1).unwrap();
            }
        }
        """
        stripped = vmi.strip_cfg_test_and_comments(sample)
        for _, pat in vmi.FORBIDDEN_PROD_PATTERNS:
            self.assertIsNone(pat.search(stripped))

    def test_is_test_only_rust_file_classifies_test_modules_only(self) -> None:
        base = pathlib.Path("/repo/modules/proxy-guard/src")
        self.assertTrue(vmi.is_test_only_rust_file(base / "main_tests.rs", base))
        self.assertTrue(vmi.is_test_only_rust_file(base / "storage" / "tests.rs", base))
        self.assertTrue(vmi.is_test_only_rust_file(base / "test_helpers.rs", base))
        self.assertTrue(vmi.is_test_only_rust_file(base / "auth_test_support.rs", base))
        self.assertFalse(vmi.is_test_only_rust_file(base / "proxy_server" / "utils.rs", base))

    def test_live_repo_passes_6_crate_zero_panic_and_security_invariants(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(_SCRIPT_DIR / "verify_museai_invariants.py")],
            cwd=str(_SCRIPT_DIR.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("[OK] verify_museai_invariants [gateway-modules (all 6 Rust crates)]:", proc.stdout)


if __name__ == "__main__":
    unittest.main()
