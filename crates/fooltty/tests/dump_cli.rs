use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use term_core::master_key::MasterKey;
use term_core::scrollback_store::{list_chunks_in, save_tab_cmdhist_in, tab_cmdhist_path_in};
use term_core::scrollback_writer::ScrollbackWriter;

fn run_fooltty(
    args: &[&str],
    state_home: &std::path::Path,
    stdin_password: &str,
) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fooltty"))
        .args(args)
        .env("XDG_STATE_HOME", state_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fooltty binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_password.as_bytes())
        .unwrap();
    child.wait_with_output().expect("wait for fooltty")
}

#[test]
fn cli_dump_scrollback_and_history_decrypt_end_to_end() {
    let base = std::env::temp_dir().join(format!("fooltty-cli-dump-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let session = "cli-work";
    let tab_id = 2u64;
    let password = "correct-horse-battery-staple";
    let master = MasterKey::derive(password);

    let mut writer = ScrollbackWriter::new().unwrap();
    let tx = writer.sender();
    tx.register(base.clone(), session, tab_id, &master, None, Vec::new());
    tx.append_owned(session, tab_id, b"hello encrypted scrollback\r\n".to_vec());
    writer.shutdown();

    save_tab_cmdhist_in(
        &base,
        session,
        tab_id,
        &master,
        &[b"echo one".as_slice(), b"ls -la".as_slice()],
    )
    .unwrap();

    let chunks = list_chunks_in(&base, session, tab_id);
    assert_eq!(chunks.len(), 1);
    let chunk_path = chunks[0].1.to_string_lossy().into_owned();
    let hist_path = tab_cmdhist_path_in(&base, session, tab_id)
        .to_string_lossy()
        .into_owned();

    // 1. --dump-scrollback via --session + --tab
    let out = run_fooltty(
        &["--dump-scrollback", "--session", session, "--tab", "2"],
        &base,
        &format!("{password}\n"),
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"hello encrypted scrollback\r\n");

    // 2. --dump-scrollback via direct file path (infers session & tab id)
    let out = run_fooltty(&["--dump-scrollback", &chunk_path], &base, &format!("{password}\n"));
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"hello encrypted scrollback\r\n");

    // 3. --dump-history via direct file path (infers session & tab id)
    let out = run_fooltty(&["--dump-history", &hist_path], &base, &format!("{password}\n"));
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"echo one\nls -la\n");

    // 4. Wrong password fails closed with empty stdout and non-zero exit code.
    let bad = run_fooltty(&["--dump-history", &hist_path], &base, "wrong-password\n");
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("authentication failed"),
        "unexpected stderr: {stderr}"
    );

    let _ = fs::remove_dir_all(&base);
}
