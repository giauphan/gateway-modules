//! End-to-end tests for `muse-ai v0.3.0`:
//! 1. Automatic first-use `MuseSkillBootstrap` (`mod_muse_ai__account_skill` + on-disk `SKILL.md`
//!    files) on HAR import, account upsert, manual `/v1/accounts/{id}/bootstrap-skills`, and CVM
//!    `vm_id` migration, plus custom `SKILL.md` upsert & MCP `list_video_skills`.
//! 2. Persistent cross-account `MuseVideoMemory` (`mod_muse_ai__memory`) REST & MCP CRUD
//!    (`recall_video_memory`, `save_video_memory`) and mid-render account quota failover E2E:
//!    Scene 1 renders on `acc-primary`, Scene 2 triggers `acc-primary` 24-hour quota cooldown and
//!    rotates to `acc-backup`, while `acc-backup` receives 100% of Character Bible, Style Grade,
//!    Scene 1 Monotonic Prop State, and I2V Motion Delta continuity!

use muse_ai::config::Config;
use muse_ai::providers::museai::accounts::{MuseAccount, MuseAccountPool, RotationStrategy};
use muse_ai::providers::museai::memory::{recall_video_memory, record_thread_last_leased_account};
use muse_ai::providers::museai::skills::{
    ensure_account_skills_bootstrapped, list_bootstrapped_accounts, BUILTIN_SKILL_PACK_VERSION,
};
use muse_ai::providers::museai::video::{
    execute_multi_scene_with_stitcher, parse_and_validate_video_request, save_video_media,
    VideoStitcherPort,
};
use muse_ai::standalone::handlers::handle_request;
use muse_ai::standalone::service::MuseStandaloneService;
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

static E2E_LOCK: Mutex<()> = Mutex::new(());

fn setup_v030_env() -> (PathBuf, MuseStandaloneService) {
    let dir = std::env::temp_dir().join(format!("muse_v030_e2e_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir temp dir");
    std::env::set_var("MUSE_AI_BASE_DIR", &dir);
    std::env::set_var("MUSE_AI_DISABLE_BG_CLEANUP", "1");
    std::env::set_var("MUSE_AI_QUIET_LOGS", "1");
    std::env::set_var("GW_STATE_DIR", dir.join("state"));
    std::env::set_var("GW_MODULE_DB_PATH", dir.join("gateway.db"));
    std::env::set_var("GW_MODULE_DB_PREFIX", "mod_muse_ai__");
    let svc = MuseStandaloneService::new(dir.clone()).expect("init standalone service");
    (dir, svc)
}

fn parse_body(resp: &Value) -> Value {
    let raw = resp.get("body").and_then(Value::as_str).unwrap_or("{}");
    serde_json::from_str(raw).unwrap_or_else(|_| json!({}))
}

struct StubContinuityStitcher;

impl VideoStitcherPort for StubContinuityStitcher {
    fn extract_last_frame_png(&self, clip_path: &Path) -> io::Result<Vec<u8>> {
        if !clip_path.exists() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "clip missing"));
        }
        Ok(b"\x89PNG\r\n\x1a\nmock_last_frame_png".to_vec())
    }

    fn stitch_clips(
        &self,
        clip_paths: &[PathBuf],
        output_path: &Path,
        _target_aspect_ratio: Option<&str>,
    ) -> io::Result<()> {
        if let Some(parent) = output_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut combined = b"\x00\x00\x00\x18ftypisom".to_vec();
        for p in clip_paths {
            combined.extend_from_slice(&std::fs::read(p)?);
        }
        std::fs::write(output_path, combined)
    }

    fn probe_duration_secs(&self, _video_path: &Path) -> Option<f64> {
        Some(30.0)
    }
}

#[test]
fn account_skill_bootstrap_har_upsert_vm_migration_and_mcp_tools() {
    let _guard = E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, svc) = setup_v030_env();

    // 1. /health reports memory_table and skill pack v1.0.0 with >=3 built-in skills
    let health = parse_body(&handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/health" }),
        &svc,
    ));
    assert_eq!(health["memory_table"], "mod_muse_ai__memory");
    assert_eq!(health["skills"]["pack_version"], BUILTIN_SKILL_PACK_VERSION);
    assert!(health["skills"]["installed_skills"].as_u64().unwrap_or(0) >= 3);

    // 2. HAR import automatically bootstraps skills for the new account
    let inner_session = json!({
        "vm_id": "vm-alpha-01",
        "endpoint_url": "wss://vm-alpha-01.metaaivm.com/v1/noise?auth_token=tok_alpha"
    })
    .to_string();
    let sample_har = json!({
        "log": {
            "entries": [{
                "request": {
                    "method": "GET",
                    "url": "https://muse.ai/api/session",
                    "headers": [{ "name": "Cookie", "value": "hatch_sess=alpha_cookie" }],
                    "cookies": []
                },
                "response": { "status": 200, "content": { "text": inner_session } }
            }]
        }
    });
    let har_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/har/import?account_id=acc-alpha&label=Alpha",
            "body": sample_har.to_string()
        }),
        &svc,
    );
    assert_eq!(har_resp["status"], 200);
    let har_body = parse_body(&har_resp);
    assert_eq!(har_body["skills_bootstrapped"], true);
    assert_eq!(har_body["skill_pack_version"], BUILTIN_SKILL_PACK_VERSION);

    // Verify on-disk SKILL.md files exist and SQLite recorded acc-alpha
    for skill_id in [
        "director-dramaturgy",
        "continuity-i2v-delta",
        "audio-dialogue-isolation",
    ] {
        assert!(
            dir.join("skills").join(skill_id).join("SKILL.md").is_file(),
            "missing seeded SKILL.md for {skill_id}"
        );
    }
    let second_call =
        ensure_account_skills_bootstrapped("acc-alpha", "vm-alpha-01").expect("cached hit");
    assert!(
        !second_call.newly_bootstrapped,
        "repeat bootstrap on same vm_id must hit RwLock/SQLite cache without re-writing"
    );
    let migrated =
        ensure_account_skills_bootstrapped("acc-alpha", "vm-alpha-02").expect("vm migration");
    assert!(
        migrated.newly_bootstrapped && migrated.last_vm_id == "vm-alpha-02",
        "CVM vm_id migration must re-bootstrap and update last_vm_id"
    );

    // 3. Manual /v1/accounts/{id}/bootstrap-skills endpoint + custom skill upsert
    let manual_boot = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/v1/accounts/acc-alpha/bootstrap-skills",
            "body": json!({ "vm_id": "vm-alpha-03" }).to_string()
        }),
        &svc,
    );
    assert_eq!(manual_boot["status"], 200);
    let manual_body = parse_body(&manual_boot);
    assert_eq!(manual_body["account"]["last_vm_id"], "vm-alpha-03");

    let custom_resp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/v1/skills",
            "body": json!({
                "id": "anime-cel-lighting",
                "name": "Anime Cel Lighting",
                "description": "High-contrast sunset rim lighting lock",
                "content": "# Rules\nKeep 2D cel-shaded rim highlights consistent."
            }).to_string()
        }),
        &svc,
    );
    assert_eq!(custom_resp["status"], 200);

    let mcp_skills = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/mcp",
            "body": {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "muse-ai__list_video_skills", "arguments": {} }
            }
        }),
        &svc,
    );
    assert_eq!(mcp_skills["status"], 200);
    let mcp_skills_body = parse_body(&mcp_skills);
    assert_eq!(mcp_skills_body["result"]["isError"], false);
    let text = mcp_skills_body["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("{}");
    let decoded: Value = serde_json::from_str(text).expect("valid skill json");
    assert_eq!(decoded["count"], 4);

    // 4. REST & MCP video memory CRUD
    let save_mcp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/mcp",
            "body": {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "muse-ai__save_video_memory",
                    "arguments": {
                        "memory_key": "series:fox-ep1",
                        "character_bible": "Young orange fox wearing a woven straw satchel",
                        "style_grade": "Warm Pixar-grade 3D cinema, 35mm golden hour"
                    }
                }
            }
        }),
        &svc,
    );
    assert_eq!(save_mcp["status"], 200);

    let recall_mcp = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/muse-ai/mcp",
            "body": {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "muse-ai__recall_video_memory",
                    "arguments": { "memory_key": "series:fox-ep1" }
                }
            }
        }),
        &svc,
    );
    assert_eq!(recall_mcp["status"], 200);

    let get_mem = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/v1/memories/series:fox-ep1" }),
        &svc,
    );
    assert_eq!(get_mem["status"], 200);
    let mem_json = parse_body(&get_mem);
    assert_eq!(
        mem_json["memory"]["character_bible"],
        "Young orange fox wearing a woven straw satchel"
    );

    let del_mem = handle_request(
        &json!({ "method": "DELETE", "path": "/custom/muse-ai/v1/memories/series:fox-ep1" }),
        &svc,
    );
    assert_eq!(del_mem["status"], 200);
    let after_del = handle_request(
        &json!({ "method": "GET", "path": "/custom/muse-ai/v1/memories/series:fox-ep1" }),
        &svc,
    );
    assert_eq!(after_del["status"], 404);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn multi_scene_quota_failover_preserves_cross_account_video_memory_and_bootstraps_backup() {
    let _guard = E2E_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, _svc) = setup_v030_env();

    let pool = Arc::new(MuseAccountPool::new(
        vec![
            MuseAccount {
                id: "acc-primary".into(),
                label: "Primary Account".into(),
                base_url: "https://muse.ai".into(),
                cookie: "hatch_sess=primary".into(),
                ws_url: String::new(),
                vm_id: "vm-prim-1".into(),
                access_token: String::new(),
                notary_token: String::new(),
                proxy_url: None,
                enabled: true,
            },
            MuseAccount {
                id: "acc-backup".into(),
                label: "Backup Account".into(),
                base_url: "https://muse.ai".into(),
                cookie: "hatch_sess=backup".into(),
                ws_url: String::new(),
                vm_id: "vm-back-2".into(),
                access_token: String::new(),
                notary_token: String::new(),
                proxy_url: None,
                enabled: true,
            },
        ],
        2,
        120,
        300,
    ));
    // Primary-first routing so acc-primary is always preferred until Scene 2 quota cooldown!
    pool.update_routing_policy(false, RotationStrategy::LeastLoadedRoundRobin, 5);

    let body = serde_json::to_vec(&json!({
        "id": "video-failover-mem-030",
        "memory_key": "series:fox-and-stones",
        "character_bible": "Anthropomorphic young red fox in linen tunic carrying heavy grey river stones",
        "style_grade": "Stylized 3D Pixar-grade forest lighting, 35mm anamorphic warmth",
        "aspect_ratio": "9:16",
        "prompt": "Scene 1 (10s): Fox trudges uphill clutching three heavy grey stones.\nScene 2 (10s): Wise elder tortoise speaks gently beside mossy lantern.\nScene 3 (10s): Fox sets the heavy stones down on the grass and smiles freely."
    }))
    .expect("serialize request");

    let mut req = parse_and_validate_video_request(&body).expect("parse multi-scene request");
    assert_eq!(req.memory_key.as_deref(), Some("series:fox-and-stones"));
    let plan = req.multi_scene.take().expect("3-scene plan");
    assert_eq!(plan.scenes.len(), 3);

    let observed_prompts: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed_prompts);
    let pool_clone = Arc::clone(&pool);

    let res = execute_multi_scene_with_stitcher(
        req,
        plan,
        &Config::default(),
        &StubContinuityStitcher,
        move |clip_payload, _cfg, _wait| {
            let payload_val: Value = serde_json::from_slice(clip_payload).expect("clip json");
            let clip_job_id = payload_val["job_id"].as_str().unwrap_or("").to_string();
            let prompt_sent = payload_val["messages"][0]["content"]
                .as_str()
                .unwrap_or("")
                .to_string();

            let mut excluded: Vec<&str> = Vec::new();
            loop {
                let lease = pool_clone
                    .acquire_with_wait(&excluded, None, std::time::Duration::from_secs(2))
                    .expect("acquire pooled account");
                let acc_id = lease.account_id().to_string();
                let _ = ensure_account_skills_bootstrapped(&acc_id, &lease.account().vm_id);
                record_thread_last_leased_account(Some(&acc_id));

                if clip_job_id.ends_with("-s2") && acc_id == "acc-primary" {
                    drop(lease);
                    pool_clone.mark_cooldown_for(
                        "acc-primary",
                        10_800,
                        "24-hour video generation limit reached",
                    );
                    excluded.push("acc-primary");
                    continue;
                }

                observed_clone
                    .lock()
                    .unwrap()
                    .push((acc_id.clone(), prompt_sent.clone()));
                save_video_media(
                    &clip_job_id,
                    format!("\x00\x00\x00\x18ftypmp42clip_{clip_job_id}_{acc_id}").as_bytes(),
                )
                .expect("save mock mp4 clip");

                let fake_vm_url = format!(
                    "https://57004190-bb16-4e36-8c1f-695a4de1d5e1.metaaivm.com/fs/raw/workspace/your_files/{clip_job_id}.mp4"
                );
                return Ok(json!({
                    "id": format!("cmpl-{clip_job_id}"),
                    "thread_id": format!("thr-{acc_id}"),
                    "choices": [{ "message": { "role": "assistant", "content": fake_vm_url } }]
                })
                .to_string());
            }
        },
    )
    .expect("3-scene stitched failover execution must succeed");

    assert_eq!(res["status"], "completed");
    assert_eq!(res["stitched"], true);
    assert_eq!(res["memory_key"], "series:fox-and-stones");

    let recorded = observed_prompts.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].0, "acc-primary", "Scene 1 runs on acc-primary");
    assert_eq!(
        recorded[1].0, "acc-backup",
        "Scene 2 must fail over cleanly to acc-backup after acc-primary quota cooldown"
    );
    assert_eq!(
        recorded[2].0, "acc-backup",
        "Scene 3 continues on healthy acc-backup while acc-primary is on cooldown"
    );

    let scene2_prompt = &recorded[1].1;
    assert!(
        scene2_prompt.contains("Character Bible: Anthropomorphic young red fox in linen tunic"),
        "acc-backup must recall Character Bible from SQLite memory: {scene2_prompt}"
    );
    assert!(
        scene2_prompt.contains("Style & Grade Lock: Stylized 3D Pixar-grade forest lighting"),
        "acc-backup must recall Style Grade Lock from SQLite memory: {scene2_prompt}"
    );
    assert!(
        scene2_prompt.contains("Prior Monotonic State (Scene 1):"),
        "acc-backup must recall Scene 1 monotonic prop state: {scene2_prompt}"
    );
    assert!(
        scene2_prompt.contains(
            "[I2V Motion Delta — Scene 2/3]: Continue seamlessly from the attached final frame"
        ),
        "acc-backup must compile I2V Motion Delta prompt on Scene 2: {scene2_prompt}"
    );

    let bootstrapped = list_bootstrapped_accounts().expect("list bootstrapped");
    let boot_ids: Vec<&str> = bootstrapped.iter().map(|b| b.account_id.as_str()).collect();
    assert!(boot_ids.contains(&"acc-primary"));
    assert!(boot_ids.contains(&"acc-backup"));

    let final_mem = recall_video_memory("series:fox-and-stones")
        .expect("recall memory")
        .expect("memory record exists");
    assert_eq!(final_mem.last_scene_index, 3);
    assert_eq!(final_mem.last_account_id, "acc-backup");
    assert!(final_mem.prop_state_json.contains("\"completed_scene\":3"));

    let _ = std::fs::remove_dir_all(dir);
}
