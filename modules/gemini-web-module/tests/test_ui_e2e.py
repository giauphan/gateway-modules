#!/usr/bin/env python3
"""Playwright headless Chromium E2E test suite for /custom/gemini-web/ui.

Spawns a local HTTP bridge forwarding /custom/gemini-web/* requests over stdio-stream
to the compiled Rust `gemini-web-module` binary backed by a temporary SQLite DB,
then exercises all 3 dashboard tabs (Session & HAR Import, Conversations, Tasks).
"""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
from playwright.sync_api import sync_playwright

MODULE_DIR = pathlib.Path(__file__).resolve().parent.parent
FIXTURE_HAR = MODULE_DIR / "tests" / "fixtures" / "gemini_sample.har"


def resolve_binary() -> pathlib.Path:
    candidates = [
        MODULE_DIR / "target" / "release" / "gemini-web-module",
        MODULE_DIR / "target" / "debug" / "gemini-web-module",
        MODULE_DIR / "gemini-web-module",
    ]
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise FileNotFoundError(
        f"No executable gemini-web-module binary found in {[str(p) for p in candidates]}"
    )


def start_stdio_http_bridge(
    bin_path: pathlib.Path, db_path: pathlib.Path
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, str]:
    env = {
        **os.environ,
        "GATEWAY_DB_PATH": str(db_path),
        "GEMINI_WEB_BASE_DIR": str(db_path.parent),
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            self._forward("GET")

        def do_POST(self) -> None:
            self._forward("POST")

        def _forward(self, method: str) -> None:
            if self.path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            req_frame = {
                "id": "ui-e2e",
                "method": method,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": raw_body,
            }
            proc = subprocess.run(
                [str(bin_path)],
                input=json.dumps(req_frame) + "\n",
                text=True,
                capture_output=True,
                env=env,
                timeout=20,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                self.send_response(502)
                self.send_header("content-type", "application/json")
                self.end_headers()
                err = {"error": f"module crashed: {proc.stderr.strip()}"}
                self.wfile.write(json.dumps(err).encode("utf-8"))
                return

            resp = json.loads(proc.stdout.strip().splitlines()[-1])
            status = int(resp.get("status", 200))
            body = resp.get("body", "")
            body_bytes = body.encode("utf-8") if isinstance(body, str) else b""
            self.send_response(status)
            for k, v in (resp.get("headers") or {}).items():
                if k.lower() != "content-length":
                    self.send_header(k, str(v))
            self.send_header("content-length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{port}"


def launch_chromium(playwright):
    explicit = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE", "").strip()
    if explicit:
        return playwright.chromium.launch(headless=True, executable_path=explicit)
    try:
        return playwright.chromium.launch(headless=True)
    except Exception:
        for fallback in (
            "/usr/bin/brave-browser",
            "/usr/bin/google-chrome",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
        ):
            if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
                return playwright.chromium.launch(headless=True, executable_path=fallback)
        raise


def run_ui_e2e() -> None:
    bin_path = resolve_binary()
    assert FIXTURE_HAR.is_file(), f"Missing fixture HAR: {FIXTURE_HAR}"

    with tempfile.TemporaryDirectory(prefix="gemini_web_ui_e2e_") as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)
        db_path = tmp_path / "gateway.db"
        cookie_file = tmp_path / "ck-gemini.txt"
        cookie_file.write_text(
            "__Secure-1PSID=g.a000UIE2E_PSID_0001; SAPISID=sapi_ui_e2e_token_9999",
            encoding="utf-8",
        )

        server, _thread, base_url = start_stdio_http_bridge(bin_path, db_path)
        console_errors: list[str] = []
        page_errors: list[str] = []

        try:
            with sync_playwright() as p:
                browser = launch_chromium(p)
                context = browser.new_context()
                page = context.new_page()
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text)
                    if msg.type == "error"
                    else None,
                )
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                # Stub only live-Google network routes so CI runs 100% offline & deterministic
                def handle_bootstrap(route):
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "ok": True,
                                "authenticated": True,
                                "email": "ci-tester@gmail.com",
                                "authuser": 0,
                                "cookie_configured": True,
                                "at_token_configured": True,
                                "api_key_configured": True,
                                "build_label": "boq_gemini-web-uiserver_20261212.01_p0",
                                "source": "existing",
                                "message": "Authenticated as ci-tester@gmail.com",
                            }
                        ),
                    )

                def handle_conversations(route):
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "conversations": [
                                    {
                                        "conversation_id": "c_38c2e7c76c1bb3b3",
                                        "title": "Tra Cứu Thông Tin Laptop Asus",
                                    }
                                ],
                                "count": 1,
                            }
                        ),
                    )

                def handle_conv_turns(route):
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "conversation_id": "c_38c2e7c76c1bb3b3",
                                "turns": [
                                    {
                                        "conversation_id": "c_38c2e7c76c1bb3b3",
                                        "prompt": "Kiểm tra cấu hình Asus",
                                        "response_text": "Thông tin laptop Asus đã sẵn sàng.",
                                    }
                                ],
                                "count": 1,
                            }
                        ),
                    )

                page.route("**/custom/gemini-web/session/bootstrap", handle_bootstrap)
                page.route("**/custom/gemini-web/conversations?*", handle_conversations)
                page.route("**/custom/gemini-web/conversations/get?*", handle_conv_turns)

                # 1. Load /custom/gemini-web/ui
                page.goto(f"{base_url}/custom/gemini-web/ui", wait_until="networkidle")
                assert page.locator("#badgeCookie").inner_text().strip() == "NO COOKIE"
                assert page.locator("#badgeAt").inner_text().strip() == "NO XSRF (AT)"

                # 2. Switch to Session & HAR Import tab
                page.click("#tab-btn-session")
                assert page.locator("#pane-session.active").is_visible()
                assert page.locator("#savedCookiePreview").inner_text().strip() == "(not configured)"

                # 2a. Load ck-gemini.txt via file picker
                page.set_input_files(
                    "#quickSessionFile",
                    {
                        "name": "ck-gemini.txt",
                        "mimeType": "text/plain",
                        "buffer": cookie_file.read_bytes(),
                    },
                )
                page.wait_for_function(
                    "() => document.getElementById('quickSessionInput').value.includes('__Secure-1PSID=g.a000UIE2E_PSID_0001')"
                )
                assert "Loaded ck-gemini.txt" in page.locator("#bootstrapOut").inner_text()

                # 2b. Upload HAR fixture -> hits REAL Rust binary /har/import & updates badges/overview live
                page.set_input_files(
                    "#harFile",
                    {
                        "name": "gemini_sample.har",
                        "mimeType": "application/json",
                        "buffer": FIXTURE_HAR.read_bytes(),
                    },
                )
                page.click("button:has-text('Upload .har File')")
                page.wait_for_function(
                    "() => document.getElementById('harOut').textContent.includes('seeded_task_ids')"
                )
                har_out = json.loads(page.locator("#harOut").inner_text())
                assert har_out["authuser"] == 2
                assert har_out["cookie_present"] is True
                assert har_out["at_token_present"] is True
                assert har_out["api_key_present"] is True
                assert len(har_out["seeded_task_ids"]) == 1

                # Live badge & Saved Session Overview update (still on Session tab, no reload!)
                page.wait_for_function(
                    "() => document.getElementById('badgeCookie').textContent === 'Cookie Set'"
                )
                assert page.locator("#pane-session.active").is_visible()
                assert page.locator("#badgeAt").inner_text().strip() == "XSRF READY"
                assert page.locator("#badgeApi").inner_text().strip() == "API KEY READY"
                assert "2 cookie(s)" in page.locator("#savedCookiePreview").inner_text()
                assert "..." in page.locator("#savedAtPreview").inner_text()
                assert "..." in page.locator("#savedApiPreview").inner_text()
                assert page.locator("#savedTaskCount").inner_text().strip() == "1"

                # 2c. Direct Session Configuration -> hits REAL Rust binary /config
                page.fill("#cfgAuthuser", "0")
                page.fill("#cfgTimeout", "45")
                page.click("#btnSaveCfg")
                page.wait_for_function(
                    "() => document.getElementById('cfgOut').style.display !== 'none' && document.getElementById('cfgOut').textContent.includes('\"timeout_secs\": 45')"
                )
                assert page.locator("#pane-session.active").is_visible()
                assert page.locator("#hdrAuth").inner_text().strip() == "0"
                assert page.locator("#savedAuthuser").inner_text().strip() == "0"

                # 2d. Test & Refresh Current Session button
                page.click("#btnTestSession")
                page.wait_for_function(
                    "() => document.getElementById('bootstrapOut').textContent.includes('ci-tester@gmail.com')"
                )
                boot_out = json.loads(page.locator("#bootstrapOut").inner_text())
                assert boot_out["authenticated"] is True
                assert boot_out["email"] == "ci-tester@gmail.com"

                # 3. Tab Conversations -> Fetch, Turns, Continue in Task
                page.click("#tab-btn-conversations")
                assert page.locator("#pane-conversations.active").is_visible()
                page.click("button:has-text('Fetch Conversations')")
                page.wait_for_selector("#convTbody:has-text('Tra Cứu Thông Tin Laptop Asus')")

                page.click("#convTbody button:has-text('Turns')")
                page.wait_for_selector("#convTurnsOut:visible")
                assert "Thông tin laptop Asus" in page.locator("#convTurnsOut").inner_text()

                page.click("#convTbody button:has-text('Continue in Task')")
                assert page.locator("#pane-tasks.active").is_visible()
                assert page.locator("#taskConvId").input_value() == "c_38c2e7c76c1bb3b3"

                # 4. Tab Tasks -> Verify seeded task, Create Pending, View/Edit, Delete
                assert "Fixture Greeting" in page.locator("#tasksTbody").inner_text()
                page.fill("#taskTitle", "UI E2E Pending Task")
                page.fill("#taskPrompt", "Reply with OK")
                page.click("#btnCreateQueue")
                page.wait_for_selector("#tasksTbody:has-text('UI E2E Pending Task')")

                # Inspect & Edit task
                row = page.locator("#tasksTbody tr", has_text="UI E2E Pending Task")
                row.locator("button:has-text('View')").click()
                page.wait_for_selector("#taskDetailCard:visible")
                assert page.locator("#editPrompt").input_value() == "Reply with OK"
                page.fill("#editTitle", "UI E2E Updated Task")
                page.click("#taskDetailCard button:has-text('Save Changes')")
                page.wait_for_selector("#tasksTbody:has-text('UI E2E Updated Task')")

                # Delete updated task
                updated_row = page.locator("#tasksTbody tr", has_text="UI E2E Updated Task")
                updated_row.locator("button:has-text('Delete')").click()
                page.wait_for_function(
                    "() => !document.getElementById('tasksTbody').textContent.includes('UI E2E Updated Task')"
                )

                # 4a. Test Thread Mode selector (#taskThreadMode): default auto, new strips old conv_id, continue validates missing conv_id
                assert page.locator("#taskThreadMode").is_visible()
                assert page.locator("#taskThreadMode").input_value() == "auto"

                # Mode 'new' with an old conversation_id still filled -> backend must create a fresh thread (empty conversation_id)
                page.select_option("#taskThreadMode", "new")
                page.fill("#taskTitle", "UI E2E New Thread Task")
                page.fill("#taskPrompt", "Start fresh thread")
                page.click("#btnCreateQueue")
                page.wait_for_selector("#tasksTbody:has-text('UI E2E New Thread Task')")
                new_thread_row = page.locator("#tasksTbody tr", has_text="UI E2E New Thread Task")
                new_thread_row.locator("button:has-text('View')").click()
                page.wait_for_selector("#taskDetailCard:visible")
                assert page.locator("#editConvId").input_value() == ""
                new_thread_row.locator("button:has-text('Delete')").click()
                page.wait_for_function(
                    "() => !document.getElementById('tasksTbody').textContent.includes('UI E2E New Thread Task')"
                )

                # Mode 'continue' with empty conversation_id -> backend returns 400 and UI surfaces the validation error
                console_count_before_400 = len(console_errors)
                page.select_option("#taskThreadMode", "continue")
                page.fill("#taskConvId", "")
                page.fill("#taskPrompt", "Must require old thread")
                page.click("#btnCreateQueue")
                page.wait_for_function(
                    "() => document.getElementById('taskStatusMsg').textContent.includes('requires a non-empty conversation_id')"
                )
                # Drop only the expected HTTP 400 network log from the intentional validation test above.
                console_errors[:] = [
                    err
                    for idx, err in enumerate(console_errors)
                    if idx < console_count_before_400 or "400 (Bad Request)" not in err
                ]

                # Restore mode 'auto' and old conversation_id for Create & Run Now check
                page.select_option("#taskThreadMode", "auto")
                page.fill("#taskConvId", "c_38c2e7c76c1bb3b3")

                # 4b. Test Create & Run Now UI flow (stubbing live Gemini call while asserting thread_mode & conversation_id payload)
                captured_run_payloads = []

                def handle_create_and_run(route):
                    post = route.request.post_data_json or {}
                    if post.get("run_immediately"):
                        captured_run_payloads.append(post)
                        route.fulfill(
                            status=200,
                            content_type="application/json",
                            body=json.dumps(
                                {
                                    "id": "task_ui_e2e_run",
                                    "title": "Live Run Check",
                                    "prompt": "Reply with OK",
                                    "model": "gemini-4-carbon",
                                    "status": "completed",
                                    "conversation_id": "c_38c2e7c76c1bb3b3",
                                    "response_id": "r_ui_e2e_1",
                                    "result_text": "OK_UI_E2E",
                                    "error_message": None,
                                    "authuser": 0,
                                }
                            ),
                        )
                    else:
                        route.continue_()

                page.route("**/custom/gemini-web/tasks/create", handle_create_and_run)
                page.route(
                    "**/custom/gemini-web/tasks/get?id=task_ui_e2e_run",
                    lambda route: route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "id": "task_ui_e2e_run",
                                "title": "Live Run Check",
                                "prompt": "Reply with OK",
                                "model": "gemini-4-carbon",
                                "status": "completed",
                                "conversation_id": "c_38c2e7c76c1bb3b3",
                                "response_id": "r_ui_e2e_1",
                                "result_text": "OK_UI_E2E",
                                "error_message": None,
                                "authuser": 0,
                            }
                        ),
                    ),
                )
                page.fill("#taskPrompt", "Reply with OK")
                page.click("#btnCreateRun")
                page.wait_for_function(
                    "() => document.getElementById('inspectorOutput').textContent.includes('OK_UI_E2E')"
                )
                assert page.locator("#taskDetailCard").is_visible()
                assert len(captured_run_payloads) == 1
                assert captured_run_payloads[0].get("thread_mode") == "auto"
                assert captured_run_payloads[0].get("conversation_id") == "c_38c2e7c76c1bb3b3"

                browser.close()

            assert not console_errors, f"Browser console errors: {console_errors}"
            assert not page_errors, f"Uncaught page errors: {page_errors}"
            print("PASS: All 3 tabs Playwright UI E2E checks succeeded with 0 console/page errors!")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    t0 = time.time()
    run_ui_e2e()
    print(f"Completed in {time.time() - t0:.2f}s")
