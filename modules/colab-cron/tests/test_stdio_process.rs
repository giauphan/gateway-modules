use colab_cron::rpc::{read_bounded_stdio_line, BoundedLineOutcome, MAX_STDIO_LINE_BYTES};
use serde_json::{json, Value};
use std::error::Error;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::process::{Command, Stdio};

#[test]
fn stdio_stream_out_of_process_roundtrip() -> Result<(), Box<dyn Error>> {
    let temp_base = std::env::temp_dir().join(format!("colab_cron_stdio_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_base);
    std::fs::create_dir_all(&temp_base)?;

    let bin = env!("CARGO_BIN_EXE_colab-cron");
    let mut child = Command::new(bin)
        .arg("--http-port")
        .arg("0")
        .env("COLAB_CRON_BASE_DIR", &temp_base)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut reader = BufReader::new(stdout);

    // 1. Health check
    writeln!(
        stdin,
        "{}",
        json!({ "method": "GET", "path": "/custom/colab-cron/health" })
    )?;
    stdin.flush()?;

    let mut line1 = String::new();
    reader.read_line(&mut line1)?;
    let resp1: Value = serde_json::from_str(&line1)?;
    assert_eq!(resp1["status"], 200);
    let body1: Value = serde_json::from_str(resp1["body"].as_str().ok_or("missing body")?)?;
    assert_eq!(body1["status"], "healthy");
    assert_eq!(body1["module"], "colab-cron");

    // 2. Cron evaluate via MCP /tools/call
    writeln!(
        stdin,
        "{}",
        json!({
            "method": "POST",
            "path": "/tools/call",
            "body": json!({
                "name": "colab-cron__evaluate_cron_schedule",
                "arguments": { "expression": "*/10 * * * *", "count": 3 }
            }).to_string()
        })
    )?;
    stdin.flush()?;

    let mut line2 = String::new();
    reader.read_line(&mut line2)?;
    let resp2: Value = serde_json::from_str(&line2)?;
    assert_eq!(resp2["status"], 200);
    let body2: Value = serde_json::from_str(resp2["body"].as_str().ok_or("missing body")?)?;
    let text2 = body2["content"][0]["text"]
        .as_str()
        .ok_or("missing mcp text")?;
    let eval_json: Value = serde_json::from_str(text2)?;
    assert_eq!(eval_json["valid"], true);
    assert_eq!(eval_json["next_utc"].as_array().map(Vec::len), Some(3));

    drop(stdin);
    let status = child.wait()?;
    assert!(status.success());

    let _ = std::fs::remove_dir_all(&temp_base);
    Ok(())
}

#[test]
fn stdio_stream_rejects_oversized_frame_with_413_and_keeps_serving() -> Result<(), Box<dyn Error>> {
    // An oversized line is drained instead of buffered, and the next frame stays intact.
    let mut scratch = Vec::new();
    let mut cur = Cursor::new(b"aaaaaaaaaa\n{\"ok\":1}\n".to_vec());
    assert!(matches!(
        read_bounded_stdio_line(&mut cur, &mut scratch, 8)?,
        BoundedLineOutcome::TooLarge { drained_bytes: 10 }
    ));
    assert_eq!(
        read_bounded_stdio_line(&mut cur, &mut scratch, 8)?,
        BoundedLineOutcome::Line("{\"ok\":1}".to_string())
    );

    let temp_base =
        std::env::temp_dir().join(format!("colab_cron_stdio_413_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_base);
    std::fs::create_dir_all(&temp_base)?;

    let bin = env!("CARGO_BIN_EXE_colab-cron");
    let mut child = Command::new(bin)
        .arg("--http-port")
        .arg("0")
        .env("COLAB_CRON_BASE_DIR", &temp_base)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut reader = BufReader::new(stdout);

    let oversized = vec![b'x'; MAX_STDIO_LINE_BYTES + 64];
    stdin.write_all(&oversized)?;
    stdin.write_all(b"\n")?;
    stdin.flush()?;

    let mut line_413 = String::new();
    reader.read_line(&mut line_413)?;
    let resp_413: Value = serde_json::from_str(&line_413)?;
    assert_eq!(resp_413["status"], 413);

    writeln!(
        stdin,
        "{}",
        json!({ "method": "GET", "path": "/custom/colab-cron/health" })
    )?;
    stdin.flush()?;

    let mut line_200 = String::new();
    reader.read_line(&mut line_200)?;
    let resp_200: Value = serde_json::from_str(&line_200)?;
    assert_eq!(resp_200["status"], 200);

    drop(stdin);
    let status = child.wait()?;
    assert!(status.success());

    let _ = std::fs::remove_dir_all(&temp_base);
    Ok(())
}
