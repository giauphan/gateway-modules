//! Optional live-test helper stubs used only when `MUSE_LIVE_TEST=1`.

use std::io;

pub fn save_live_owned_session(_session_id: &str) -> io::Result<()> {
    Ok(())
}

pub fn log_owned_record_schema(_record: &serde_json::Value) {}
