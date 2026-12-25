use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use super::*;
use crate::pty::PtySession;
use crate::runtime::window_runtime_dir;
use crate::scrollback_store::{
    list_chunks_in, next_chunk_id_in, remove_tab_history_in, tab_history_dir_in,
};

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
    assert_eq!(detect_shell("/opt/homebrew/bin/fish"), Some(SupportedShell::Fish));
    assert_eq!(detect_shell("/bin/sh"), None);
    assert_eq!(detect_shell("/usr/bin/dash"), None);
    assert_eq!(detect_shell("/usr/bin/nu"), None);
}

#[test]
fn fish_history_session_id_is_valid_fish_var_name_and_injective() {
    let cases = [
        ("work", 1, "fooltty_work__t1"),
        ("work-1", 7, "fooltty_work_2d1__t7"),
        ("work_1", 2, "fooltty_work_5f1__t2"),
        ("../a/b", 3, "fooltty__2e_2e_2fa_2fb__t3"),
    ];
    for (session, tab_id, expected) in cases {
        let id = fish_history_session_id(session, tab_id);
        assert_eq!(id, expected);
        assert!(
            id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "fish_history id must be a valid fish variable name: {id}"
        );
    }
    assert_ne!(
        fish_history_session_id("work_t1", 2),
        fish_history_session_id("work", 12)
    );
}

#[test]
fn configures_bash_zsh_and_fish_and_respects_existing_args() {
    let base = test_temp_dir("config");
    let runtime_dir = window_runtime_dir().expect("runtime dir");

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
            &base.join("1"),
            "work",
            1,
            HistorySeed::None,
        )
        .unwrap(),
        None
    );
    assert_eq!(custom.args, vec!["-c", "echo hi"]);
    assert!(!custom.env.contains_key("HISTFILE"));

    // Bash
    let tab1 = base.join("1");
    let mut bash_cfg = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    assert_eq!(
        configure_tab_shell_history(
            &mut bash_cfg,
            &runtime_dir,
            &tab1,
            "work",
            1,
            HistorySeed::None,
        )
        .unwrap(),
        Some(SupportedShell::Bash)
    );
    let expected_bash_hist = tab1.join("bash_history").to_string_lossy().into_owned();
    assert_eq!(bash_cfg.env.get("HISTFILE"), Some(&expected_bash_hist));
    assert_eq!(bash_cfg.env.get("FOOLTTY_HISTFILE"), Some(&expected_bash_hist));
    assert_eq!(bash_cfg.args.len(), 2);
    assert_eq!(bash_cfg.args[0], "--rcfile");
    let rc_meta = fs::metadata(&bash_cfg.args[1]).expect("bashrc exists");
    assert_eq!(rc_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&tab1).unwrap().permissions().mode() & 0o777, 0o700);

    // Zsh
    let tab2 = base.join("2");
    let mut zsh_cfg = PtySpawnConfig {
        program: Some("/usr/bin/zsh".into()),
        ..PtySpawnConfig::default()
    };
    zsh_cfg.env.insert("ZDOTDIR".into(), "/custom/zdot".into());
    assert_eq!(
        configure_tab_shell_history(
            &mut zsh_cfg,
            &runtime_dir,
            &tab2,
            "work",
            2,
            HistorySeed::None,
        )
        .unwrap(),
        Some(SupportedShell::Zsh)
    );
    let expected_zsh_hist = tab2.join("zsh_history").to_string_lossy().into_owned();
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

    // Fish: never mutates XDG_DATA_HOME or args, only sets fish_history session id.
    let tab3 = base.join("3");
    let mut fish_cfg = PtySpawnConfig {
        program: Some("/usr/bin/fish".into()),
        login_shell: true,
        ..PtySpawnConfig::default()
    };
    fish_cfg.env.insert("XDG_DATA_HOME".into(), "/custom/data".into());
    assert_eq!(
        configure_tab_shell_history(
            &mut fish_cfg,
            &runtime_dir,
            &tab3,
            "work-1",
            3,
            HistorySeed::None,
        )
        .unwrap(),
        Some(SupportedShell::Fish)
    );
    assert_eq!(
        fish_cfg.env.get("XDG_DATA_HOME"),
        Some(&"/custom/data".to_string()),
        "fish configuration must never touch XDG_DATA_HOME"
    );
    assert_eq!(
        fish_cfg.env.get("fish_history"),
        Some(&"fooltty_work_2d1__t3".to_string())
    );
    assert!(fish_cfg.args.is_empty(), "fish keeps native login arg0");
    assert!(tab3.is_dir());

    let _ = fs::remove_dir_all(&runtime_dir);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn fish_history_cleanup_only_removes_matching_tab_or_session() {
    let data_home = test_temp_dir("fish-clean");
    let fish_dir = data_home.join("fish");
    fs::create_dir_all(&fish_dir).unwrap();

    let global = fish_dir.join("fish_history");
    let work_t1 = fish_history_path_in(&data_home, "work-1", 1);
    let work_t1_read = fish_dir.join(format!(
        "{}_read_history",
        fish_history_session_id("work-1", 1)
    ));
    let work_t2 = fish_history_path_in(&data_home, "work-1", 2);
    let other_t1 = fish_history_path_in(&data_home, "other", 1);

    for p in [&global, &work_t1, &work_t1_read, &work_t2, &other_t1] {
        fs::write(p, "data").unwrap();
    }

    remove_tab_fish_history_in(&data_home, "work-1", 1);
    assert!(!work_t1.exists());
    assert!(!work_t1_read.exists());
    assert!(work_t2.exists());
    assert!(other_t1.exists());
    assert!(global.exists());

    remove_session_fish_history_in(&data_home, "work-1");
    assert!(!work_t2.exists());
    assert!(other_t1.exists());
    assert!(global.exists());

    let _ = fs::remove_dir_all(&data_home);
}

#[test]
fn scrollback_chunk_listing_ignores_shell_history_files_and_remove_cleans_them() {
    let state_home = test_temp_dir("chunks");
    let tab_dir = tab_history_dir_in(&state_home, "work", 1);
    ensure_tab_history_dir(&tab_dir).unwrap();
    fs::write(
        tab_command_history_path(&tab_dir, SupportedShell::Bash).unwrap(),
        "echo a\n",
    )
    .unwrap();
    fs::write(
        tab_command_history_path(&tab_dir, SupportedShell::Zsh).unwrap(),
        "echo b\n",
    )
    .unwrap();

    assert!(list_chunks_in(&state_home, "work", 1).is_empty());
    assert_eq!(next_chunk_id_in(&state_home, "work", 1), Some(1));

    remove_tab_history_in(&state_home, "work", 1);
    assert!(!tab_dir.exists());
    let _ = fs::remove_dir_all(&state_home);
}

#[test]
fn bash_pty_isolates_per_tab_history_without_touching_global_histfile() {
    if !Path::new("/bin/bash").exists() {
        return;
    }
    let base = test_temp_dir("bash-pty");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let fake_home = base.join("home");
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

    let tab1_dir = base.join("tab1");
    let tab2_dir = base.join("tab2");

    let mut cfg1 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg1.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg1,
        &runtime_dir,
        &tab1_dir,
        "work",
        1,
        HistorySeed::None,
    )
    .unwrap();
    let mut pty1 = PtySession::spawn(&cfg1).expect("spawn bash tab 1");
    let _ = wait_for_pty_output(&pty1, "READY>", Duration::from_secs(3));
    pty1.write_all(b"echo TAB_ONE_MARKER\nhistory\nexit\n").unwrap();
    let out1 = read_pty_until_exit(&mut pty1, Duration::from_secs(5));
    assert!(!out1.contains("GLOBAL_LEAK_SENTINEL"), "tab 1 leaked global history: {out1}");
    assert!(out1.contains("TAB_ONE_MARKER"), "tab 1 output missing command: {out1}");

    let tab1_hist = fs::read_to_string(
        tab_command_history_path(&tab1_dir, SupportedShell::Bash).unwrap(),
    )
    .expect("tab 1 bash_history created");
    assert!(tab1_hist.contains("echo TAB_ONE_MARKER"), "tab1_hist: {tab1_hist:?}");
    assert!(!tab1_hist.contains("GLOBAL_LEAK_SENTINEL"));
    assert_eq!(
        fs::read_to_string(&global_hist).unwrap(),
        "echo GLOBAL_LEAK_SENTINEL\n",
        "global ~/.bash_history must remain untouched"
    );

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
        &runtime_dir,
        &tab1_dir,
        "work",
        1,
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
        &runtime_dir,
        &tab2_dir,
        "work",
        2,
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
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let fake_home = base.join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let global_hist = fake_home.join(".zsh_history");
    fs::write(&global_hist, "echo ZSH_GLOBAL_LEAK\n").unwrap();
    fs::write(
        fake_home.join(".zshrc"),
        "HISTFILE=\"$HOME/.zsh_history\"\nsetopt SHARE_HISTORY\nPROMPT='ZREADY> '\n",
    )
    .unwrap();

    let tab1_dir = base.join("tab1");
    let tab2_dir = base.join("tab2");
    let mut cfg = PtySpawnConfig {
        program: Some(zsh_path.to_string_lossy().into_owned()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg,
        &runtime_dir,
        &tab1_dir,
        "work",
        1,
        HistorySeed::None,
    )
    .unwrap();
    let mut pty = PtySession::spawn(&cfg).expect("spawn zsh");
    let _ = wait_for_pty_output(&pty, "ZREADY>", Duration::from_secs(3));
    pty.write_all(b"echo ZSH_TAB_ONE\nprint -r -- \"ZDOT=[$ZDOTDIR]\"\nfc -l 1\nexit\n")
        .unwrap();
    let out = read_pty_until_exit(&mut pty, Duration::from_secs(5));
    assert!(!out.contains("ZSH_GLOBAL_LEAK"), "zsh leaked global history: {out}");
    assert!(out.contains("ZDOT=[]"), "zsh did not restore unset ZDOTDIR: {out}");
    let tab_hist = fs::read_to_string(
        tab_command_history_path(&tab1_dir, SupportedShell::Zsh).unwrap(),
    )
    .expect("tab zsh_history created");
    assert!(tab_hist.contains("ZSH_TAB_ONE"), "tab zsh_history: {tab_hist:?}");
    assert_eq!(fs::read_to_string(&global_hist).unwrap(), "echo ZSH_GLOBAL_LEAK\n");

    let mut cfg_r = PtySpawnConfig {
        program: Some(zsh_path.to_string_lossy().into_owned()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg_r.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg_r,
        &runtime_dir,
        &tab1_dir,
        "work",
        1,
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
        &runtime_dir,
        &tab2_dir,
        "work",
        2,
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
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn fish_pty_isolates_per_tab_history_if_installed() {
    let Some(fish_path) = find_shell_in_path("fish") else {
        return;
    };
    let base = test_temp_dir("fish-pty");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let fake_home = base.join("home");
    let xdg_data = fake_home.join("custom-xdg-data");
    let global_fish_dir = xdg_data.join("fish");
    fs::create_dir_all(&global_fish_dir).unwrap();
    let global_hist = global_fish_dir.join("fish_history");
    fs::write(&global_hist, "- cmd: echo FISH_GLOBAL_LEAK\n  when: 1\n").unwrap();
    let fish_cfg_dir = fake_home.join(".config/fish");
    fs::create_dir_all(&fish_cfg_dir).unwrap();
    // Verify config.fish itself sees the untouched XDG_DATA_HOME at startup.
    fs::write(
        fish_cfg_dir.join("config.fish"),
        "set -g STARTUP_XDG \"$XDG_DATA_HOME\"\nfunction fish_prompt; echo -n 'FREADY> '; end\nset -g fish_greeting ''\n",
    )
    .unwrap();

    let session = "work-1";
    let tab1_dir = base.join("tab1");
    let tab2_dir = base.join("tab2");
    let make_cfg = |tab_dir: &Path, tab_id: u64| {
        let mut cfg = PtySpawnConfig {
            program: Some(fish_path.to_string_lossy().into_owned()),
            cwd: Some(fake_home.clone()),
            ..PtySpawnConfig::default()
        };
        cfg.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
        cfg.env.insert(
            "XDG_CONFIG_HOME".into(),
            fake_home.join(".config").to_string_lossy().into_owned(),
        );
        cfg.env.insert(
            "XDG_DATA_HOME".into(),
            xdg_data.to_string_lossy().into_owned(),
        );
        configure_tab_shell_history(
            &mut cfg,
            &runtime_dir,
            tab_dir,
            session,
            tab_id,
            HistorySeed::None,
        )
        .unwrap();
        cfg
    };

    let mut pty = PtySession::spawn(&make_cfg(&tab1_dir, 1)).expect("spawn fish");
    let _ = wait_for_pty_output(&pty, "FREADY>", Duration::from_secs(3));
    pty.write_all(
        b"echo FISH_TAB_ONE\necho CFG_XDG=$STARTUP_XDG\nsh -c 'echo CHILD_XDG=$XDG_DATA_HOME'\nhistory | cat\nexit\n",
    )
    .unwrap();
    let out = read_pty_until_exit(&mut pty, Duration::from_secs(5));
    assert!(!out.contains("FISH_GLOBAL_LEAK"), "fish leaked global history: {out}");
    assert!(
        out.contains(&format!("CFG_XDG={}", xdg_data.display())),
        "config.fish did not see untouched XDG_DATA_HOME: {out}"
    );
    assert!(
        out.contains(&format!("CHILD_XDG={}", xdg_data.display())),
        "child process did not see untouched XDG_DATA_HOME: {out}"
    );
    let tab1_hist_path = fish_history_path_in(&xdg_data, session, 1);
    let tab_hist = fs::read_to_string(&tab1_hist_path).expect("tab fish history created");
    assert!(tab_hist.contains("FISH_TAB_ONE"), "tab fish history: {tab_hist:?}");
    assert_eq!(
        fs::read_to_string(&global_hist).unwrap(),
        "- cmd: echo FISH_GLOBAL_LEAK\n  when: 1\n"
    );

    // Fish filters out history entries whose 1-second `when` timestamp is >= its startup time;
    // advance past the current second so the restored tab loads Run 1's entries unmodified.
    std::thread::sleep(Duration::from_millis(1100));

    let mut pty_r = PtySession::spawn(&make_cfg(&tab1_dir, 1)).expect("restore fish tab 1");
    let _ = wait_for_pty_output(&pty_r, "FREADY>", Duration::from_secs(3));
    pty_r.write_all(b"history | cat\nexit\n").unwrap();
    let out_r = read_pty_until_exit(&mut pty_r, Duration::from_secs(5));
    assert!(out_r.contains("FISH_TAB_ONE"), "restored fish tab 1 missing history: {out_r}");
    assert!(!out_r.contains("FISH_GLOBAL_LEAK"), "restored fish leaked global: {out_r}");

    let mut pty2 = PtySession::spawn(&make_cfg(&tab2_dir, 2)).expect("spawn fish tab 2");
    let _ = wait_for_pty_output(&pty2, "FREADY>", Duration::from_secs(3));
    pty2.write_all(b"history | cat\nexit\n").unwrap();
    let out2 = read_pty_until_exit(&mut pty2, Duration::from_secs(5));
    assert!(!out2.contains("FISH_TAB_ONE"), "fish tab 2 leaked tab 1 history: {out2}");
    assert!(!out2.contains("FISH_GLOBAL_LEAK"), "fish tab 2 leaked global history: {out2}");

    remove_tab_fish_history_in(&xdg_data, session, 1);
    assert!(!tab1_hist_path.exists());
    assert!(global_hist.exists());

    let _ = fs::remove_dir_all(&runtime_dir);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn seeds_bash_zsh_and_fish_from_global_and_active_tab_without_overwriting() {
    let base = test_temp_dir("seed-unit");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let fake_home = base.join("home");
    let zdot = fake_home.join("custom-zdot");
    let xdg_data = fake_home.join("xdg-data");
    fs::create_dir_all(&zdot).unwrap();
    fs::create_dir_all(xdg_data.join("fish")).unwrap();

    fs::write(fake_home.join(".bash_history"), "echo BASH_GLOBAL\n").unwrap();
    fs::write(zdot.join(".zhistory"), ": 1700000000:0;echo ZSH_GLOBAL\n").unwrap();
    fs::write(
        xdg_data.join("fish/fish_history"),
        "- cmd: echo FISH_GLOBAL\n  when: 100\n",
    )
    .unwrap();

    // 1. Bash: global seed -> tab 1, tab 1 seed -> tab 2, existing tab 2 is never overwritten.
    let bash_t1 = base.join("bash-t1");
    let bash_t2 = base.join("bash-t2");
    let mut cfg = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    cfg.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(&mut cfg, &runtime_dir, &bash_t1, "work", 1, HistorySeed::Global)
        .unwrap();
    let bash_t1_hist = tab_command_history_path(&bash_t1, SupportedShell::Bash).unwrap();
    assert_eq!(fs::read_to_string(&bash_t1_hist).unwrap(), "echo BASH_GLOBAL\n");
    assert_eq!(fs::metadata(&bash_t1_hist).unwrap().permissions().mode() & 0o777, 0o600);

    // Append tab-1-only command, then seed tab 2 from tab 1.
    fs::write(&bash_t1_hist, "echo BASH_GLOBAL\necho BASH_TAB1\n").unwrap();
    let mut cfg2 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    cfg2.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg2,
        &runtime_dir,
        &bash_t2,
        "work",
        2,
        HistorySeed::Tab { tab_dir: &bash_t1, tab_id: 1 },
    )
    .unwrap();
    let bash_t2_hist = tab_command_history_path(&bash_t2, SupportedShell::Bash).unwrap();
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
        &bash_t2,
        "work",
        2,
        HistorySeed::Global,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(&bash_t2_hist).unwrap(),
        "echo BASH_TAB2_CUSTOM\n"
    );

    // 2. Zsh: respects custom ZDOTDIR/.zhistory for Global seed, then Tab seed.
    let zsh_t1 = base.join("zsh-t1");
    let zsh_t2 = base.join("zsh-t2");
    let mut zcfg1 = PtySpawnConfig {
        program: Some("/usr/bin/zsh".into()),
        ..PtySpawnConfig::default()
    };
    zcfg1.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    zcfg1.env.insert("ZDOTDIR".into(), zdot.to_string_lossy().into_owned());
    configure_tab_shell_history(&mut zcfg1, &runtime_dir, &zsh_t1, "work", 1, HistorySeed::Global)
        .unwrap();
    let zsh_t1_hist = tab_command_history_path(&zsh_t1, SupportedShell::Zsh).unwrap();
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
    configure_tab_shell_history(
        &mut zcfg2,
        &runtime_dir,
        &zsh_t2,
        "work",
        2,
        HistorySeed::Tab { tab_dir: &zsh_t1, tab_id: 1 },
    )
    .unwrap();
    let zsh_t2_hist = tab_command_history_path(&zsh_t2, SupportedShell::Zsh).unwrap();
    assert_eq!(
        fs::read_to_string(&zsh_t2_hist).unwrap(),
        ": 1700000000:0;echo ZSH_GLOBAL\n: 1700000001:0;echo ZSH_TAB1\n"
    );

    // 3. Fish: Global seed from $XDG_DATA_HOME/fish/fish_history, then Tab seed to tab 2.
    let fish_t1 = base.join("fish-t1");
    let fish_t2 = base.join("fish-t2");
    let mut fcfg1 = PtySpawnConfig {
        program: Some("/usr/bin/fish".into()),
        ..PtySpawnConfig::default()
    };
    fcfg1.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    fcfg1.env.insert("XDG_DATA_HOME".into(), xdg_data.to_string_lossy().into_owned());
    configure_tab_shell_history(&mut fcfg1, &runtime_dir, &fish_t1, "work", 1, HistorySeed::Global)
        .unwrap();
    let fish_t1_hist = fish_history_path_in(&xdg_data, "work", 1);
    assert_eq!(
        fs::read_to_string(&fish_t1_hist).unwrap(),
        "- cmd: echo FISH_GLOBAL\n  when: 100\n"
    );
    assert_eq!(fs::metadata(&fish_t1_hist).unwrap().permissions().mode() & 0o777, 0o600);

    fs::write(
        &fish_t1_hist,
        "- cmd: echo FISH_GLOBAL\n  when: 100\n- cmd: echo FISH_TAB1\n  when: 9999999999\n",
    )
    .unwrap();
    let mut fcfg2 = PtySpawnConfig {
        program: Some("/usr/bin/fish".into()),
        ..PtySpawnConfig::default()
    };
    fcfg2.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    fcfg2.env.insert("XDG_DATA_HOME".into(), xdg_data.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut fcfg2,
        &runtime_dir,
        &fish_t2,
        "work",
        2,
        HistorySeed::Tab { tab_dir: &fish_t1, tab_id: 1 },
    )
    .unwrap();
    let fish_t2_hist = fish_history_path_in(&xdg_data, "work", 2);
    let fish_t2_body = fs::read_to_string(&fish_t2_hist).unwrap();
    assert!(fish_t2_body.contains("- cmd: echo FISH_GLOBAL\n  when: 100\n"));
    assert!(fish_t2_body.contains("- cmd: echo FISH_TAB1\n"));
    assert!(
        !fish_t2_body.contains("9999999999"),
        "same-second/future fish timestamp should be clamped below startup time: {fish_t2_body:?}"
    );

    // 4. Missing source tab history succeeds without creating a destination file.
    let missing_src = base.join("missing-src");
    let bash_t3 = base.join("bash-t3");
    let mut cfg3 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        ..PtySpawnConfig::default()
    };
    cfg3.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg3,
        &runtime_dir,
        &bash_t3,
        "work",
        3,
        HistorySeed::Tab { tab_dir: &missing_src, tab_id: 99 },
    )
    .unwrap();
    assert!(!tab_command_history_path(&bash_t3, SupportedShell::Bash).unwrap().exists());

    let _ = fs::remove_dir_all(&runtime_dir);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn seed_truncation_aligns_to_record_boundaries_and_clamps_fish_timestamps() {
    let base = test_temp_dir("seed-trunc");

    // Bash/Zsh truncation drops partial leading line cleanly.
    let bash_src = base.join("src.bash");
    let bash_dst = base.join("dst.bash");
    fs::write(&bash_src, "echo first_line\necho second_line\necho third_line\n").unwrap();
    seed_history_file(&bash_src, &bash_dst, SupportedShell::Bash, 30).unwrap();
    assert_eq!(fs::read_to_string(&bash_dst).unwrap(), "echo third_line\n");

    // Fish truncation aligns to `- cmd: ` record boundary.
    let fish_src = base.join("src.fish");
    let fish_dst = base.join("dst.fish");
    let fish_content = concat!(
        "- cmd: echo one\n  when: 10\n",
        "- cmd: echo two\n  when: 20\n",
        "- cmd: echo three\n  when: 30\n",
    );
    fs::write(&fish_src, fish_content).unwrap();
    seed_history_file(&fish_src, &fish_dst, SupportedShell::Fish, 50).unwrap();
    assert_eq!(
        fs::read_to_string(&fish_dst).unwrap(),
        "- cmd: echo three\n  when: 30\n"
    );

    // Past timestamps return None (no rewrite); future/same-second timestamps clamp to now - 1.
    let past = b"- cmd: echo old\n  when: 500\n";
    assert_eq!(clamp_fish_future_timestamps(past, 1000), None);
    let current = b"- cmd: echo old\n  when: 500\n- cmd: echo fresh\n  when: 1000\n";
    assert_eq!(
        clamp_fish_future_timestamps(current, 1000).unwrap(),
        b"- cmd: echo old\n  when: 500\n- cmd: echo fresh\n  when: 999\n"
    );

    // Dangling symlink at destination must never be followed or overwritten.
    let target = base.join("symlink-target");
    let link_dst = base.join("symlink-dst");
    std::os::unix::fs::symlink(&target, &link_dst).unwrap();
    seed_history_file(&bash_src, &link_dst, SupportedShell::Bash, 1024).unwrap();
    assert!(!target.exists(), "seeding must never follow a symlink destination");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn bash_pty_seeds_new_session_from_global_and_new_tabs_from_active_tab() {
    if !Path::new("/bin/bash").exists() {
        return;
    }
    let base = test_temp_dir("bash-seed-pty");
    let runtime_dir = window_runtime_dir().expect("runtime dir");
    let fake_home = base.join("home");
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

    let tab1_dir = base.join("tab1");
    let tab2_dir = base.join("tab2");

    // 1. New named session's first tab seeds from global ~/.bash_history without mutating it.
    let mut cfg1 = PtySpawnConfig {
        program: Some("/bin/bash".into()),
        cwd: Some(fake_home.clone()),
        ..PtySpawnConfig::default()
    };
    cfg1.env.insert("HOME".into(), fake_home.to_string_lossy().into_owned());
    configure_tab_shell_history(
        &mut cfg1,
        &runtime_dir,
        &tab1_dir,
        "seeded",
        1,
        HistorySeed::Global,
    )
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
        &tab2_dir,
        "seeded",
        2,
        HistorySeed::Tab { tab_dir: &tab1_dir, tab_id: 1 },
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
    let tab1_hist = fs::read_to_string(
        tab_command_history_path(&tab1_dir, SupportedShell::Bash).unwrap(),
    )
    .unwrap();
    assert!(tab1_hist.contains("GLOBAL_SEED_CMD"));
    assert!(tab1_hist.contains("TAB_ONE_SEED_CMD"));
    assert!(!tab1_hist.contains("TAB_TWO_ONLY_CMD"));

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
        &runtime_dir,
        &tab1_dir,
        "seeded",
        1,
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
    let _ = fs::remove_dir_all(&base);
}
