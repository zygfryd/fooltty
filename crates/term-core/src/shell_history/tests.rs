use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use super::*;
use crate::master_key::MasterKey;
use crate::pty::PtySession;
use crate::runtime::window_runtime_dir;
use crate::scrollback_store::{
    ensure_tab_history_dir, list_chunks_in, next_chunk_id_in, remove_tab_history_in,
    save_tab_cmdhist_in, tab_cmdhist_path_in, tab_history_dir_in,
};

fn test_master() -> MasterKey {
    MasterKey::from_bytes([0x42; 32])
}

fn test_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fooltty-shell-hist-{}-{tag}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn read_pty_until_exit(pty: &mut PtySession, timeout: Duration) -> String {
    let fd = pty.master_raw_fd();
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let wait_ms = remaining.as_millis().clamp(1, 50) as libc::c_int;
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                out.extend_from_slice(&buf[..n as usize]);
                continue;
            }
            if n == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if pty.try_wait_exited().is_some() {
            // Drain any remaining buffered output after exit.
            loop {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    out.extend_from_slice(&buf[..n as usize]);
                } else {
                    break;
                }
            }
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn wait_for_pty_output(pty: &PtySession, needle: &str, timeout: Duration) -> String {
    let fd = pty.master_raw_fd();
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
        if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                out.extend_from_slice(&buf[..n as usize]);
                if String::from_utf8_lossy(&out).contains(needle) {
                    break;
                }
            } else {
                break;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn detects_supported_shells_by_basename() {
    assert_eq!(detect_shell("/bin/bash"), Some(SupportedShell::Bash));
    assert_eq!(detect_shell("bash"), Some(SupportedShell::Bash));
    assert_eq!(detect_shell("/usr/local/bin/zsh"), Some(SupportedShell::Zsh));
    assert_eq!(detect_shell("/opt/homebrew/bin/fish"), None);
    assert_eq!(detect_shell("/bin/sh"), None);
    assert_eq!(detect_shell("/usr/bin/dash"), None);
    assert_eq!(detect_shell("/usr/bin/nu"), None);
}

#[test]
fn configures_bash_and_zsh_and_respects_existing_args() {
    let state_home = test_temp_dir("config");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let master = test_master();

    // Existing args are left untouched.
    let mut custom = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        args: vec!["-c".into(), "echo hi".into()],
        ..PtySpawnConfig::default()
    };
    assert_eq!(
        configure_tab_shell_history(
            &mut custom,
            &runtime_dir,
            &state_home,
            "work",
            1,
            &master,
            HistorySeed::None,
        )
        .unwrap(),
        None
    );
    assert_eq!(custom.args, vec!["-c", "echo hi"]);
    assert!(!custom.env.contains_key("HISTFILE"));

    // Bash: live histfile lives inside <runtime_dir>/h/t1.bash, not in state_home.
    let mut bash_cfg = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    let configured_bash = configure_tab_shell_history(
        &mut bash_cfg,
        &runtime_dir,
        &state_home,
        "work",
        1,
        &master,
        HistorySeed::None,
    )
    .unwrap()
    .expect("bash configured");
    let expected_bash_path = runtime_command_history_path(&runtime_dir, 1, SupportedShell::Bash);
    let expected_bash_hist = expected_bash_path.to_string_lossy().into_owned();
    assert_eq!(configured_bash.history.shell, SupportedShell::Bash);
    assert_eq!(configured_bash.history.live_path, expected_bash_path);
    assert!(configured_bash.initial_sync.is_none());
    assert_eq!(bash_cfg.env.get("HISTFILE"), Some(&expected_bash_hist));
    assert_eq!(bash_cfg.env.get("FOOLTTY_HISTFILE"), Some(&expected_bash_hist));
    assert_eq!(bash_cfg.args.len(), 2);
    assert_eq!(bash_cfg.args[0], "--rcfile");
    let rc_meta = fs::metadata(&bash_cfg.args[1]).expect("bashrc exists");
    assert_eq!(rc_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(runtime_dir.join("h")).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!tab_history_dir_in(&state_home, "work", 1).join("bash_history").exists());

    // Zsh: live histfile lives inside <runtime_dir>/h/t2.zsh.
    let mut zsh_cfg = PtySpawnConfig {
        program: Some("/usr/bin/zsh".into()),
        ..PtySpawnConfig::default()
    };
    zsh_cfg.env.insert("ZDOTDIR".into(), "/custom/zdot".into());
    let configured_zsh = configure_tab_shell_history(
        &mut zsh_cfg,
        &runtime_dir,
        &state_home,
        "work",
        2,
        &master,
        HistorySeed::None,
    )
    .unwrap()
    .expect("zsh configured");
    let expected_zsh_path = runtime_command_history_path(&runtime_dir, 2, SupportedShell::Zsh);
    let expected_zsh_hist = expected_zsh_path.to_string_lossy().into_owned();
    assert_eq!(configured_zsh.history.shell, SupportedShell::Zsh);
    assert_eq!(configured_zsh.history.live_path, expected_zsh_path);
    assert!(zsh_cfg.args.is_empty(), "zsh keeps login arg0");
    assert_eq!(zsh_cfg.env.get("HISTFILE"), Some(&expected_zsh_hist));
    assert_eq!(zsh_cfg.env.get("FOOLTTY_ORIG_ZDOTDIR"), Some(&"/custom/zdot".to_string()));
    assert_eq!(zsh_cfg.env.get("FOOLTTY_HAD_ZDOTDIR"), Some(&"1".to_string()));
    let zdot = runtime_dir.join("zdot");
    assert_eq!(zsh_cfg.env.get("ZDOTDIR"), Some(&zdot.to_string_lossy().into_owned()));
    assert_eq!(fs::metadata(&zdot).unwrap().permissions().mode() & 0o777, 0o700);
    for name in [".zshenv", ".zprofile", ".zshrc", ".zlogin"] {
        let meta = fs::metadata(zdot.join(name)).expect("zsh wrapper exists");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    assert!(!tab_history_dir_in(&state_home, "work", 2).join("zsh_history").exists());

    let _ = fs::remove_dir_all(&runtime_dir);
    let _ = fs::remove_dir_all(&state_home);
}

#[test]
fn scrollback_chunk_listing_ignores_shell_history_files_and_remove_cleans_them() {
    let state_home = test_temp_dir("chunks");
    let master = test_master();
    let tab_dir = tab_history_dir_in(&state_home, "work", 1);
    ensure_tab_history_dir(&tab_dir).unwrap();
    save_tab_cmdhist_in(
        &state_home,
        "work",
        1,
        &master,
        &[b"echo a".as_slice(), b"echo b".as_slice()],
    )
    .unwrap();

    assert!(list_chunks_in(&state_home, "work", 1).is_empty());
    assert_eq!(next_chunk_id_in(&state_home, "work", 1), Some(1));

    remove_tab_history_in(&state_home, "work", 1);
    assert!(!tab_dir.exists());
    let _ = fs::remove_dir_all(&state_home);
}

#[test]
fn bash_and_zsh_canonical_parsers_formatters_and_metafication_roundtrip() {
    // 1. Zsh UTF-8 metafication (Polish + CJK bytes in 0x83..=0xa2) + extended header + multiline.
    let utf8_cmd = "echo \"zażółć 文字\"".as_bytes();
    let multiline_cmd = b"if true; then\n  echo hi\nfi";
    let colon_cmd = b": 123:4;literal";
    let canonical: Vec<&[u8]> = vec![utf8_cmd, multiline_cmd, colon_cmd];

    let zsh_encoded = format_shell_history(SupportedShell::Zsh, &canonical);
    // Metafied UTF-8 bytes must not contain raw bytes in 0x83..=0xa2 unless preceded by 0x83.
    assert!(zsh_encoded.contains(&ZSH_META));
    let (parsed_from_zsh, consumed) = parse_shell_history(SupportedShell::Zsh, &zsh_encoded, true);
    assert_eq!(consumed, zsh_encoded.len());
    let parsed_slices: Vec<&[u8]> = parsed_from_zsh.iter().map(|c| c.as_slice()).collect();
    assert_eq!(parsed_slices, canonical);

    // Zsh extended history header `: <ts>:<dur>;` is stripped cleanly.
    let zsh_ext = b": 1700000000:4;cargo test\n: 1700000005:0;echo line1\\\nline2\n";
    let (parsed_ext, consumed_ext) = parse_shell_history(SupportedShell::Zsh, zsh_ext, false);
    assert_eq!(consumed_ext, zsh_ext.len());
    assert_eq!(parsed_ext.len(), 2);
    assert_eq!(&**parsed_ext[0], b"cargo test");
    assert_eq!(&**parsed_ext[1], b"echo line1\nline2");

    // Incremental parsing leaves incomplete lines / trailing `\\\n` unconsumed when !eof.
    let partial_zsh = b": 1700000000:0;done\n: 1700000001:0;multi\\\n";
    let (p_cmds, p_consumed) = parse_shell_history(SupportedShell::Zsh, partial_zsh, false);
    assert_eq!(p_cmds.len(), 1);
    assert_eq!(&**p_cmds[0], b"done");
    assert_eq!(p_consumed, b": 1700000000:0;done\n".len());

    // 2. Bash parsing strips `#<epoch>` timestamp lines and preserves raw UTF-8; formatting
    //    collapses multiline commands cleanly onto a single line.
    let bash_raw = b"#1700000000\necho first\n#1700000005\necho second\n#1700000009\n";
    let (b_cmds, b_consumed) = parse_shell_history(SupportedShell::Bash, bash_raw, false);
    assert_eq!(b_cmds.len(), 2);
    assert_eq!(&**b_cmds[0], b"echo first");
    assert_eq!(&**b_cmds[1], b"echo second");
    assert_eq!(
        b_consumed,
        b"#1700000000\necho first\n#1700000005\necho second\n".len()
    );

    let bash_formatted = format_shell_history(SupportedShell::Bash, &[utf8_cmd, multiline_cmd]);
    assert_eq!(
        &**bash_formatted,
        format!(
            "{}\nif true; then echo hi; fi\n",
            std::str::from_utf8(utf8_cmd).unwrap()
        )
        .as_bytes()
    );
}

#[test]
fn restores_encrypted_history_across_bash_and_zsh_in_fresh_runtime_dir() {
    let base = test_temp_dir("enc-restore-cross-shell");
    let state_home = base.join("state");
    let runtime1 = window_runtime_dir().expect("runtime1");
    let runtime2 = window_runtime_dir().expect("runtime2");
    let master = test_master();

    // 1. Save canonical commands to shell-independent <tab_id>/history.
    let utf8_cmd = "echo \"zażółć 文字\"".as_bytes();
    save_tab_cmdhist_in(
        &state_home,
        "work",
        1,
        &master,
        &[b"echo ENCRYPTED_SHARED_SECRET".as_slice(), utf8_cmd],
    )
    .unwrap();
    let enc_path = tab_cmdhist_path_in(&state_home, "work", 1);
    assert_eq!(enc_path.file_name().and_then(|n| n.to_str()), Some("history"));
    let raw_enc = fs::read(&enc_path).unwrap();
    assert!(!raw_enc.windows(16).any(|w| w == b"ENCRYPTED_SHARED"));

    // 2. Restore into runtime1 as bash -> raw UTF-8 lines + InitialHistorySync anchor.
    let mut bash_cfg = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    let configured = configure_tab_shell_history(
        &mut bash_cfg,
        &runtime1,
        &state_home,
        "work",
        1,
        &master,
        HistorySeed::None,
    )
    .unwrap()
    .unwrap();
    let init = configured.initial_sync.expect("restored bash has initial_sync");
    assert_eq!(init.live_stamp, stat_regular_file(&configured.history.live_path).unwrap());
    assert_eq!(init.next_frame_seq, 1);
    assert_eq!(
        fs::read_to_string(&configured.history.live_path).unwrap(),
        "echo ENCRYPTED_SHARED_SECRET\necho \"zażółć 文字\"\n"
    );
    assert_eq!(
        fs::metadata(&configured.history.live_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 3. Cold restore the SAME tab into runtime2 as zsh -> metafied zsh format!
    fs::remove_dir_all(&runtime1).unwrap();
    let mut zsh_cfg = PtySpawnConfig {
        program: Some("/usr/bin/zsh".into()),
        ..PtySpawnConfig::default()
    };
    let restored_zsh = configure_tab_shell_history(
        &mut zsh_cfg,
        &runtime2,
        &state_home,
        "work",
        1,
        &master,
        HistorySeed::None,
    )
    .unwrap()
    .unwrap();
    assert!(restored_zsh.initial_sync.is_some());
    let zsh_live_bytes = fs::read(&restored_zsh.history.live_path).unwrap();
    let (decoded, _) = parse_shell_history(SupportedShell::Zsh, &zsh_live_bytes, true);
    assert_eq!(decoded.len(), 2);
    assert_eq!(&**decoded[0], b"echo ENCRYPTED_SHARED_SECRET");
    assert_eq!(&**decoded[1], utf8_cmd);

    // 4. Seeding tab 2 from tab 1 when live_path is None falls back to tab 1's encrypted history.
    let mut bash_t2 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    let seeded_t2 = configure_tab_shell_history(
        &mut bash_t2,
        &runtime2,
        &state_home,
        "work",
        2,
        &master,
        HistorySeed::Tab { tab_id: 1, live_path: None },
    )
    .unwrap()
    .unwrap();
    assert!(seeded_t2.initial_sync.is_none());
    assert_eq!(
        fs::read_to_string(&seeded_t2.history.live_path).unwrap(),
        "echo ENCRYPTED_SHARED_SECRET\necho \"zażółć 文字\"\n"
    );

    let _ = fs::remove_dir_all(&runtime2);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn incremental_live_reader_handles_append_truncation_oversized_tail_and_symlinks() {
    use std::fs::OpenOptions;
    use std::os::unix::fs::MetadataExt;

    let base = test_temp_dir("live-incremental");
    let bash_path = base.join("t1.bash");
    fs::write(&bash_path, "echo oldest_cmd\necho middle_cmd\n").unwrap();
    let ino = fs::metadata(&bash_path).unwrap().ino();
    let len0 = fs::metadata(&bash_path).unwrap().len();

    // Appending in place yields only the newly appended delta bytes plus FD stamp/read_end.
    {
        let mut f = OpenOptions::new().append(true).open(&bash_path).unwrap();
        f.write_all(b"echo newest_cmd\n").unwrap();
    }
    let len1 = fs::metadata(&bash_path).unwrap().len();
    match read_live_history_incremental(&bash_path, Some(ino), len0, 1024).unwrap() {
        LiveHistoryRead::Delta { stamp, read_end, bytes } => {
            assert_eq!(stamp.ino, ino);
            assert_eq!(stamp.len, len1);
            assert_eq!(read_end, len1);
            assert_eq!(&**bytes, b"echo newest_cmd\n");
        }
        LiveHistoryRead::FullRewrite { .. } => panic!("expected incremental delta"),
    }

    // Truncating triggers FullRewrite; oversized file keeps the newest line-aligned tail and
    // reports the exact read_end offset so incomplete trailing lines are never skipped.
    {
        let mut f = OpenOptions::new().append(true).open(&bash_path).unwrap();
        f.write_all(b"partial_tail").unwrap();
    }
    let len2 = fs::metadata(&bash_path).unwrap().len();
    match read_live_history_incremental(&bash_path, Some(ino), 9999, 36).unwrap() {
        LiveHistoryRead::FullRewrite { stamp, read_end, bytes } => {
            assert_eq!(stamp.ino, ino);
            assert_eq!(stamp.len, len2);
            assert_eq!(read_end, len2);
            assert_eq!(&**bytes, b"echo newest_cmd\npartial_tail");
            let (cmds, consumed) = parse_shell_history(SupportedShell::Bash, &bytes, false);
            assert_eq!(cmds.len(), 1);
            assert_eq!(&**cmds[0], b"echo newest_cmd");
            let unconsumed = (bytes.len() - consumed) as u64;
            assert_eq!(read_end - unconsumed, len1);
        }
        LiveHistoryRead::Delta { .. } => panic!("expected full rewrite on truncation"),
    }

    // Symlink at live_path is rejected via O_NOFOLLOW.
    let link_path = base.join("link.bash");
    std::os::unix::fs::symlink(&bash_path, &link_path).unwrap();
    assert!(read_live_history_incremental(&link_path, None, 0, 1024).is_err());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn zsh_trailing_backslash_does_not_merge_next_command() {
    let cmds: Vec<&[u8]> = vec![
        b"echo foo\\\\",
        b"echo trailing_single\\",
        b"ls -la",
        b"echo inner\\\\\nsecond_line",
        b"pwd",
    ];
    let formatted = format_shell_history(SupportedShell::Zsh, &cmds);
    let (parsed, consumed) = parse_shell_history(SupportedShell::Zsh, &formatted, true);
    assert_eq!(consumed, formatted.len());
    assert_eq!(parsed.len(), 5, "trailing backslash must never merge adjacent entries");
    assert_eq!(&**parsed[0], b"echo foo\\\\ ");
    assert_eq!(&**parsed[1], b"echo trailing_single\\ ");
    assert_eq!(&**parsed[2], b"ls -la");
    assert_eq!(&**parsed[3], b"echo inner\\\\\nsecond_line");
    assert_eq!(&**parsed[4], b"pwd");
}

#[test]
fn bash_pty_isolates_per_tab_history_without_touching_global_histfile() {
    if !Path::new("/bin/bash").exists() {
        return;
    }
    let base = test_temp_dir("bash-pty");
    let state_home = base.join("state");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let runtime_dir_restore = window_runtime_dir().expect("runtime dir restore");
    let fake_home = base.join("home");
    let master = test_master();
    fs::create_dir_all(&fake_home).unwrap();

    let global_hist = fake_home.join(".bash_history");
    fs::write(&global_hist, "echo GLOBAL_LEAK_SENTINEL\n").unwrap();
    fs::write(
        fake_home.join(".profile"),
        "if [ -r \"$HOME/.bashrc\" ]; then . \"$HOME/.bashrc\"; fi\n",
    )
    .unwrap();
    fs::write(
        fake_home.join(".bashrc"),
        "HISTFILE=\"$HOME/.bash_history\"\nPROMPT_COMMAND=\"true\"\nPS1='READY> '\n",
    )
    .unwrap();

    let mut cfg1 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg1.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    let conf1 = configure_tab_shell_history(
        &mut cfg1,
        &runtime_dir,
        &state_home,
        "work",
        1,
        &master,
        HistorySeed::None,
    )
    .unwrap()
    .unwrap();
    let mut pty1 = PtySession::spawn(&cfg1).expect("spawn bash tab 1");
    let _ = wait_for_pty_output(&pty1, "READY>", Duration::from_secs(3));
    pty1.write_all(b"echo TAB_ONE_MARKER\nhistory\nexit\n").unwrap();
    let out1 = read_pty_until_exit(&mut pty1, Duration::from_secs(5));
    assert!(!out1.contains("GLOBAL_LEAK_SENTINEL"), "tab 1 leaked global history: {out1}");
    assert!(out1.contains("TAB_ONE_MARKER"), "tab 1 output missing command: {out1}");

    let tab1_hist = fs::read_to_string(&conf1.history.live_path).expect("tab 1 live hist created");
    assert!(tab1_hist.contains("echo TAB_ONE_MARKER"), "tab1_hist: {tab1_hist:?}");
    assert!(!tab1_hist.contains("GLOBAL_LEAK_SENTINEL"));
    assert_eq!(
        fs::read_to_string(&global_hist).unwrap(),
        "echo GLOBAL_LEAK_SENTINEL\n",
        "global ~/.bash_history must remain untouched"
    );

    // Persist parsed canonical commands and remove live file before cold restore.
    let (cmds, _) = parse_shell_history(SupportedShell::Bash, tab1_hist.as_bytes(), true);
    save_tab_cmdhist_in(&state_home, "work", 1, &master, &cmds).unwrap();
    remove_live_history_file(&conf1.history);

    let mut cfg1_restore = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg1_restore
        .env
        .insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg1_restore,
        &runtime_dir_restore,
        &state_home,
        "work",
        1,
        &master,
        HistorySeed::None,
    )
    .unwrap();
    let mut pty1_r = PtySession::spawn(&cfg1_restore).expect("restore bash tab 1");
    let _ = wait_for_pty_output(&pty1_r, "READY>", Duration::from_secs(3));
    pty1_r.write_all(b"history\nexit\n").unwrap();
    let out1_r = read_pty_until_exit(&mut pty1_r, Duration::from_secs(5));
    assert!(
        out1_r.contains("echo TAB_ONE_MARKER"),
        "restored tab 1 did not reload history: {out1_r}"
    );
    assert!(
        !out1_r.contains("GLOBAL_LEAK_SENTINEL"),
        "restored tab 1 leaked global history: {out1_r}"
    );
    assert_eq!(
        out1_r.matches("echo TAB_ONE_MARKER").count(),
        1,
        "restored tab 1 duplicated history entry: {out1_r}"
    );

    let mut cfg2 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg2.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg2,
        &runtime_dir_restore,
        &state_home,
        "work",
        2,
        &master,
        HistorySeed::None,
    )
    .unwrap();
    let mut pty2 = PtySession::spawn(&cfg2).expect("spawn bash tab 2");
    let _ = wait_for_pty_output(&pty2, "READY>", Duration::from_secs(3));
    pty2.write_all(b"history\nexit\n").unwrap();
    let out2 = read_pty_until_exit(&mut pty2, Duration::from_secs(5));
    assert!(!out2.contains("TAB_ONE_MARKER"), "tab 2 leaked tab 1 history: {out2}");
    assert!(!out2.contains("GLOBAL_LEAK_SENTINEL"), "tab 2 leaked global history: {out2}");

    let _ = fs::remove_dir_all(&runtime_dir);
    let _ = fs::remove_dir_all(&runtime_dir_restore);
    let _ = fs::remove_dir_all(&base);
}

fn find_shell_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[test]
fn zsh_pty_isolates_per_tab_history_if_installed() {
    let Some(zsh_path) = find_shell_in_path("zsh") else {
        return;
    };
    let base = test_temp_dir("zsh-pty");
    let state_home = base.join("state");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let runtime_dir_restore = window_runtime_dir().expect("runtime dir restore");
    let fake_home = base.join("home");
    let master = test_master();
    fs::create_dir_all(&fake_home).unwrap();
    let global_hist = fake_home.join(".zsh_history");
    fs::write(&global_hist, "echo ZSH_GLOBAL_LEAK\n").unwrap();
    fs::write(
        fake_home.join(".zshrc"),
        "HISTFILE=\"$HOME/.zsh_history\"\nsetopt SHARE_HISTORY\nPROMPT='ZREADY> '\n",
    )
    .unwrap();

    let mut cfg = PtySpawnConfig {
        program: Some(zsh_path.to_string_lossy().into_owned()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    let conf1 = configure_tab_shell_history(
        &mut cfg,
        &runtime_dir,
        &state_home,
        "work",
        1,
        &master,
        HistorySeed::None,
    )
    .unwrap()
    .unwrap();
    let mut pty = PtySession::spawn(&cfg).expect("spawn zsh");
    let _ = wait_for_pty_output(&pty, "ZREADY>", Duration::from_secs(3));
    pty.write_all(b"echo ZSH_TAB_ONE\nprint -r -- \"ZDOT=[$ZDOTDIR]\"\nfc -l 1\nexit\n")
        .unwrap();
    let out = read_pty_until_exit(&mut pty, Duration::from_secs(5));
    assert!(!out.contains("ZSH_GLOBAL_LEAK"), "zsh leaked global history: {out}");
    assert!(out.contains("ZDOT=[]"), "zsh did not restore unset ZDOTDIR: {out}");
    let tab_hist = fs::read(&conf1.history.live_path).expect("tab live zsh_history created");
    assert!(
        String::from_utf8_lossy(&tab_hist).contains("ZSH_TAB_ONE"),
        "tab zsh_history: {:?}",
        String::from_utf8_lossy(&tab_hist)
    );
    assert_eq!(fs::read_to_string(&global_hist).unwrap(), "echo ZSH_GLOBAL_LEAK\n");

    let (cmds, _) = parse_shell_history(SupportedShell::Zsh, &tab_hist, true);
    save_tab_cmdhist_in(&state_home, "work", 1, &master, &cmds).unwrap();
    remove_live_history_file(&conf1.history);

    let mut cfg_r = PtySpawnConfig {
        program: Some(zsh_path.to_string_lossy().into_owned()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg_r.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg_r,
        &runtime_dir_restore,
        &state_home,
        "work",
        1,
        &master,
        HistorySeed::None,
    )
    .unwrap();
    let mut pty_r = PtySession::spawn(&cfg_r).expect("restore zsh tab 1");
    let _ = wait_for_pty_output(&pty_r, "ZREADY>", Duration::from_secs(3));
    pty_r.write_all(b"fc -l 1\nexit\n").unwrap();
    let out_r = read_pty_until_exit(&mut pty_r, Duration::from_secs(5));
    assert!(out_r.contains("ZSH_TAB_ONE"), "restored zsh tab 1 missing history: {out_r}");
    assert!(!out_r.contains("ZSH_GLOBAL_LEAK"), "restored zsh leaked global: {out_r}");

    let mut cfg2 = PtySpawnConfig {
        program: Some(zsh_path.to_string_lossy().into_owned()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg2.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg2,
        &runtime_dir_restore,
        &state_home,
        "work",
        2,
        &master,
        HistorySeed::None,
    )
    .unwrap();
    let mut pty2 = PtySession::spawn(&cfg2).expect("spawn zsh tab 2");
    let _ = wait_for_pty_output(&pty2, "ZREADY>", Duration::from_secs(3));
    pty2.write_all(b"fc -l 1\nexit\n").unwrap();
    let out2 = read_pty_until_exit(&mut pty2, Duration::from_secs(5));
    assert!(!out2.contains("ZSH_TAB_ONE"), "zsh tab 2 leaked tab 1 history: {out2}");
    assert!(!out2.contains("ZSH_GLOBAL_LEAK"), "zsh tab 2 leaked global history: {out2}");

    let _ = fs::remove_dir_all(&runtime_dir);
    let _ = fs::remove_dir_all(&runtime_dir_restore);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn seeds_bash_and_zsh_from_global_and_active_tab_without_overwriting() {
    let base = test_temp_dir("seed-unit");
    let state_home = base.join("state");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let fake_home = base.join("home");
    let zdot = fake_home.join("custom-zdot");
    let master = test_master();
    fs::create_dir_all(&zdot).unwrap();

    fs::write(fake_home.join(".bash_history"), "echo BASH_GLOBAL\n").unwrap();
    fs::write(zdot.join(".zhistory"), ": 1700000000:0;echo ZSH_GLOBAL\n").unwrap();

    // 1. Bash: global seed -> tab 1, tab 1 seed -> tab 2, existing tab 2 is never overwritten.
    let mut cfg = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    cfg.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    let bash_c1 = configure_tab_shell_history(
        &mut cfg,
        &runtime_dir,
        &state_home,
        "work",
        1,
        &master,
        HistorySeed::Global,
    )
    .unwrap()
    .unwrap();
    let bash_t1_hist = bash_c1.history.live_path;
    assert_eq!(fs::read_to_string(&bash_t1_hist).unwrap(), "echo BASH_GLOBAL\n");
    assert_eq!(fs::metadata(&bash_t1_hist).unwrap().permissions().mode() & 0o777, 0o600);

    // Append tab-1-only command, then seed tab 2 from tab 1.
    fs::write(&bash_t1_hist, "echo BASH_GLOBAL\necho BASH_TAB1\n").unwrap();
    let mut cfg2 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    cfg2.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    let bash_c2 = configure_tab_shell_history(
        &mut cfg2,
        &runtime_dir,
        &state_home,
        "work",
        2,
        &master,
        HistorySeed::Tab { tab_id: 1, live_path: Some(&bash_t1_hist) },
    )
    .unwrap()
    .unwrap();
    let bash_t2_hist = bash_c2.history.live_path;
    assert_eq!(
        fs::read_to_string(&bash_t2_hist).unwrap(),
        "echo BASH_GLOBAL\necho BASH_TAB1\n"
    );

    // Mutate tab 2 and re-run with HistorySeed::Global: existing destination must not be overwritten.
    fs::write(&bash_t2_hist, "echo BASH_TAB2_CUSTOM\n").unwrap();
    let mut cfg2_again = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    cfg2_again.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg2_again,
        &runtime_dir,
        &state_home,
        "work",
        2,
        &master,
        HistorySeed::Global,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(&bash_t2_hist).unwrap(),
        "echo BASH_TAB2_CUSTOM\n"
    );

    // 2. Zsh: respects custom ZDOTDIR/.zhistory for Global seed, then Tab seed.
    let mut zcfg1 = PtySpawnConfig {
        program: Some("/usr/bin/zsh".into()),
        ..PtySpawnConfig::default()
    };
    zcfg1.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    zcfg1.env.insert("ZDOTDIR".into(), zdot.to_string_lossy().into_owned());
    let zsh_c1 = configure_tab_shell_history(
        &mut zcfg1,
        &runtime_dir,
        &state_home,
        "work-zsh",
        1,
        &master,
        HistorySeed::Global,
    )
    .unwrap()
    .unwrap();
    let zsh_t1_hist = zsh_c1.history.live_path;
    assert_eq!(
        fs::read_to_string(&zsh_t1_hist).unwrap(),
        ": 1700000000:0;echo ZSH_GLOBAL\n"
    );
    fs::write(
        &zsh_t1_hist,
        ": 1700000000:0;echo ZSH_GLOBAL\n: 1700000001:0;echo ZSH_TAB1\n",
    )
    .unwrap();
    let mut zcfg2 = PtySpawnConfig {
        program: Some("/usr/bin/zsh".into()),
        ..PtySpawnConfig::default()
    };
    zcfg2.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    let zsh_c2 = configure_tab_shell_history(
        &mut zcfg2,
        &runtime_dir,
        &state_home,
        "work-zsh",
        2,
        &master,
        HistorySeed::Tab { tab_id: 1, live_path: Some(&zsh_t1_hist) },
    )
    .unwrap()
    .unwrap();
    let zsh_t2_hist = zsh_c2.history.live_path;
    assert_eq!(
        fs::read_to_string(&zsh_t2_hist).unwrap(),
        ": 1700000000:0;echo ZSH_GLOBAL\n: 1700000001:0;echo ZSH_TAB1\n"
    );

    // 3. Missing source tab history succeeds without creating a destination file.
    let mut cfg3 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    cfg3.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    let bash_c3 = configure_tab_shell_history(
        &mut cfg3,
        &runtime_dir,
        &state_home,
        "work",
        3,
        &master,
        HistorySeed::Tab { tab_id: 99, live_path: None },
    )
    .unwrap()
    .unwrap();
    assert!(!bash_c3.history.live_path.exists());

    let _ = fs::remove_dir_all(&runtime_dir);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn seed_truncation_aligns_to_line_boundaries_and_rejects_symlink_destination() {
    let base = test_temp_dir("seed-trunc");

    // Bash/Zsh truncation drops partial leading line cleanly.
    let bash_src = base.join("src.bash");
    let bash_dst = base.join("dst.bash");
    fs::write(&bash_src, "echo first_line\necho second_line\necho third_line\n").unwrap();
    seed_history_file(&bash_src, &bash_dst, 30).unwrap();
    assert_eq!(fs::read_to_string(&bash_dst).unwrap(), "echo third_line\n");

    // Dangling symlink at destination must never be followed or overwritten.
    let target = base.join("symlink-target");
    let link_dst = base.join("symlink-dst");
    std::os::unix::fs::symlink(&target, &link_dst).unwrap();
    seed_history_file(&bash_src, &link_dst, 1024).unwrap();
    assert!(!target.exists(), "seeding must never follow a symlink destination");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn bash_pty_seeds_new_session_from_global_and_new_tabs_from_active_tab() {
    if !Path::new("/bin/bash").exists() {
        return;
    }
    let base = test_temp_dir("bash-seed-pty");
    let state_home = base.join("state");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let runtime_dir_restore = window_runtime_dir().expect("runtime dir restore");
    let fake_home = base.join("home");
    let master = test_master();
    fs::create_dir_all(&fake_home).unwrap();

    let global_hist = fake_home.join(".bash_history");
    fs::write(&global_hist, "echo GLOBAL_SEED_CMD\n").unwrap();
    fs::write(
        fake_home.join(".profile"),
        "if [ -r \"$HOME/.bashrc\" ]; then . \"$HOME/.bashrc\"; fi\n",
    )
    .unwrap();
    fs::write(
        fake_home.join(".bashrc"),
        "HISTFILE=\"$HOME/.bash_history\"\nPROMPT_COMMAND=\"true\"\nPS1='SREADY> '\n",
    )
    .unwrap();

    // 1. New named session's first tab seeds from global ~/.bash_history without mutating it.
    let mut cfg1 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg1.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    let conf1 = configure_tab_shell_history(
        &mut cfg1,
        &runtime_dir,
        &state_home,
        "seeded",
        1,
        &master,
        HistorySeed::Global,
    )
    .unwrap()
    .unwrap();
    let mut pty1 = PtySession::spawn(&cfg1).expect("spawn seeded bash tab 1");
    let _ = wait_for_pty_output(&pty1, "SREADY>", Duration::from_secs(3));
    pty1.write_all(b"echo TAB_ONE_SEED_CMD\nhistory\nexit\n").unwrap();
    let out1 = read_pty_until_exit(&mut pty1, Duration::from_secs(5));
    assert!(out1.contains("GLOBAL_SEED_CMD"), "tab 1 missing seeded global history: {out1}");
    assert!(out1.contains("TAB_ONE_SEED_CMD"), "tab 1 missing its own command: {out1}");
    assert_eq!(
        fs::read_to_string(&global_hist).unwrap(),
        "echo GLOBAL_SEED_CMD\n",
        "global ~/.bash_history must remain untouched"
    );

    // 2. New tab created while tab 1 is active seeds from tab 1 (gets global + tab 1 commands).
    let mut cfg2 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg2.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg2,
        &runtime_dir,
        &state_home,
        "seeded",
        2,
        &master,
        HistorySeed::Tab { tab_id: 1, live_path: Some(&conf1.history.live_path) },
    )
    .unwrap();
    let mut pty2 = PtySession::spawn(&cfg2).expect("spawn seeded bash tab 2");
    let _ = wait_for_pty_output(&pty2, "SREADY>", Duration::from_secs(3));
    pty2.write_all(b"echo TAB_TWO_ONLY_CMD\nhistory\nexit\n").unwrap();
    let out2 = read_pty_until_exit(&mut pty2, Duration::from_secs(5));
    assert!(out2.contains("GLOBAL_SEED_CMD"), "tab 2 missing global seed via tab 1: {out2}");
    assert!(out2.contains("TAB_ONE_SEED_CMD"), "tab 2 missing tab 1 history: {out2}");
    assert!(out2.contains("TAB_TWO_ONLY_CMD"), "tab 2 missing its own command: {out2}");

    // 3. Tab 1's history remains isolated from tab 2's subsequent commands and restores cleanly.
    let tab1_hist = fs::read_to_string(&conf1.history.live_path).unwrap();
    assert!(tab1_hist.contains("GLOBAL_SEED_CMD"));
    assert!(tab1_hist.contains("TAB_ONE_SEED_CMD"));
    assert!(!tab1_hist.contains("TAB_TWO_ONLY_CMD"));

    let (cmds, _) = parse_shell_history(SupportedShell::Bash, tab1_hist.as_bytes(), true);
    save_tab_cmdhist_in(&state_home, "seeded", 1, &master, &cmds).unwrap();
    remove_live_history_file(&conf1.history);

    let mut cfg1_restore = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg1_restore
        .env
        .insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg1_restore,
        &runtime_dir_restore,
        &state_home,
        "seeded",
        1,
        &master,
        HistorySeed::None,
    )
    .unwrap();
    let mut pty1_r = PtySession::spawn(&cfg1_restore).expect("restore bash tab 1");
    let _ = wait_for_pty_output(&pty1_r, "SREADY>", Duration::from_secs(3));
    pty1_r.write_all(b"history\nexit\n").unwrap();
    let out1_r = read_pty_until_exit(&mut pty1_r, Duration::from_secs(5));
    assert_eq!(out1_r.matches("echo GLOBAL_SEED_CMD").count(), 1);
    assert_eq!(out1_r.matches("echo TAB_ONE_SEED_CMD").count(), 1);
    assert!(!out1_r.contains("TAB_TWO_ONLY_CMD"));

    let _ = fs::remove_dir_all(&runtime_dir);
    let _ = fs::remove_dir_all(&runtime_dir_restore);
    let _ = fs::remove_dir_all(&base);
}
