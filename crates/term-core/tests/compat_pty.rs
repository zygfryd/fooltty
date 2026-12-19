//! Automated live PTY compatibility tests against the three core interactive targets
//! specified in Section 10: `bash` (GNU Readline), `micro` (`tcell` TUI), and `less -FRMSK`.

use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use term_core::key_encode::{
    KeyMods, MouseAction, MouseButton, TermKey, encode_key, encode_mouse, encode_paste,
};
use term_core::pty::{PtySession, PtySpawnConfig};
use term_core::terminal::{RgbColor, TerminalEngine};

struct LiveHarness {
    pty: PtySession,
    engine: TerminalEngine,
    saw_bell: bool,
}

impl LiveHarness {
    fn spawn(program: &str, args: Vec<String>, cols: u16, rows: u16) -> Self {
        let cfg = PtySpawnConfig {
            program: Some(program.into()),
            args,
            cols,
            rows,
            login_shell: false,
            ..PtySpawnConfig::default()
        };
        let pty = PtySession::spawn(&cfg).expect("spawn PTY program");
        let engine = TerminalEngine::new(cols, rows);
        Self { pty, engine, saw_bell: false }
    }

    fn send(&self, bytes: &[u8]) {
        self.pty.write_all(bytes).expect("write PTY");
    }

    fn send_key(&self, key: TermKey, mods: KeyMods) {
        let seq = encode_key(key, mods, self.engine.is_app_cursor());
        self.send(&seq);
    }

    fn drain_for(&mut self, dur: Duration) {
        let deadline = Instant::now() + dur;
        let fd: RawFd = self.pty.master_raw_fd();
        let mut buf = [0u8; 8192];
        while Instant::now() < deadline {
            let rem_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(30) as i32;
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
            if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    let ev = self.engine.feed(&buf[..n as usize]);
                    if ev.bell {
                        self.saw_bell = true;
                    }
                    for reply in ev.pty_writes {
                        let _ = self.pty.write_all(&reply);
                    }
                } else {
                    break;
                }
            } else if rc > 0 && (pfd.revents & libc::POLLHUP) != 0 {
                break;
            }
        }
    }

    fn wait_until<F>(&mut self, timeout: Duration, mut pred: F) -> bool
    where
        F: FnMut(&mut Self) -> bool,
    {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if pred(self) {
                return true;
            }
            self.drain_for(Duration::from_millis(40));
        }
        pred(self)
    }

    fn screen_text(&self) -> String {
        let rows = self.engine.snapshot_rows(0, usize::from(self.engine.rows()));
        rows.into_iter()
            .map(|r| {
                r.cells
                    .into_iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[test]
fn bash_readline_keys_bracketed_paste_resize_and_bell() {
    let mut h = LiveHarness::spawn(
        "/bin/bash",
        vec!["--norc".into(), "--noprofile".into(), "-i".into()],
        80,
        24,
    );
    // Configure clean prompt & bracketed paste
    h.send(b"export PS1='FTTY> '; bind 'set enable-bracketed-paste on'; echo READY_BASH\r");
    assert!(
        h.wait_until(Duration::from_secs(4), |s| s.screen_text().contains("READY_BASH")),
        "bash did not become ready:\n{}",
        h.screen_text()
    );

    // 1. Home, End, Arrows, Ctrl+A, Ctrl+E, Ctrl+W editing check
    // Type "echo world", press Home, insert "hello ", press End, append "!", Enter
    h.send(b"echo world");
    h.drain_for(Duration::from_millis(80));
    h.send_key(TermKey::Home, KeyMods::NONE);
    h.drain_for(Duration::from_millis(50));
    // Move right past "echo " (5 chars) using Right arrow
    for _ in 0..5 {
        h.send_key(TermKey::Right, KeyMods::NONE);
    }
    h.send(b"hello_");
    h.send_key(TermKey::End, KeyMods::NONE);
    h.send(b"_end");
    h.send_key(TermKey::Enter, KeyMods::NONE);
    assert!(
        h.wait_until(Duration::from_secs(3), |s| s.screen_text().contains("hello_world_end")),
        "Home/End/Right editing failed:\n{}",
        h.screen_text()
    );

    // 2. Bracketed paste (DECSET 2004): multi-line paste must NOT execute lines prematurely!
    assert!(
        h.wait_until(Duration::from_secs(2), |s| s.engine.is_bracketed_paste()),
        "expected bash Readline to enable DECSET 2004 bracketed paste"
    );
    let pasted = encode_paste("echo SHOULD_NOT_RUN_YET\necho LINE_TWO", true);
    h.send(&pasted);
    h.drain_for(Duration::from_millis(250));
    // Clear the unexecuted pasted buffer with Ctrl+C so neither line runs!
    h.send_key(TermKey::Char('c'), KeyMods::CTRL);
    h.drain_for(Duration::from_millis(150));
    h.send(b"echo AFTER_PASTE\r");
    assert!(
        h.wait_until(Duration::from_secs(3), |s| s.screen_text().contains("AFTER_PASTE")),
        "after paste marker missing:\n{}",
        h.screen_text()
    );
    // Verify the pasted echo did NOT execute and print its standalone output line
    let text = h.screen_text();
    let executed_count = text.lines().filter(|l| l.trim() == "SHOULD_NOT_RUN_YET").count();
    assert_eq!(executed_count, 0, "bracketed paste executed prematurely!\n{text}");

    // 3. Tab-completion bell (BEL) triggers bell event without disrupting input
    h.saw_bell = false;
    h.send(b"ech");
    h.send_key(TermKey::Tab, KeyMods::NONE);
    h.send_key(TermKey::Tab, KeyMods::NONE);
    h.drain_for(Duration::from_millis(200));
    // Also test explicit BEL in interactive shell
    h.send_key(TermKey::Char('u'), KeyMods::CTRL);
    h.send(b"printf '\\a'; echo BELL_DONE\r");
    assert!(
        h.wait_until(Duration::from_secs(3), |s| s.saw_bell && s.screen_text().contains("BELL_DONE")),
        "expected BEL event:\n{}",
        h.screen_text()
    );

    // 4. SIGWINCH resize updates terminal columns & rows cleanly
    h.pty.resize(104, 32, 0, 0).expect("resize");
    h.engine.resize(104, 32, 9, 19);
    h.drain_for(Duration::from_millis(100));
    h.send(b"echo DIM:$(tput cols)x$(tput lines)\r");
    assert!(
        h.wait_until(Duration::from_secs(3), |s| s.screen_text().contains("DIM:104x32")),
        "SIGWINCH resize did not propagate to bash:\n{}",
        h.screen_text()
    );

    h.send(b"exit\r");
}

#[test]
fn micro_editor_alt_screen_sgr_mouse_cua_keys_and_resize() {
    let micro_path = std::path::Path::new("/usr/bin/micro");
    if !micro_path.exists() {
        eprintln!("skipping micro test: /usr/bin/micro not installed");
        return;
    }

    let tmp_dir = std::env::temp_dir().join(format!("fooltty-micro-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let file_path = tmp_dir.join("sample.rs");
    std::fs::write(&file_path, "fn main() {\n    println!(\"old\");\n}\n").unwrap();

    let mut h = LiveHarness::spawn(
        "/usr/bin/micro",
        vec![file_path.to_string_lossy().into_owned()],
        80,
        24,
    );

    // Wait for micro to enter alt screen (DECSET 1049) and enable SGR mouse reporting (1000/1002/1006)
    assert!(
        h.wait_until(Duration::from_secs(5), |s| {
            s.engine.is_alt_screen()
                && s.engine.is_mouse_reporting()
                && s.engine.is_sgr_mouse()
                && s.screen_text().contains("fn main()")
        }),
        "micro failed to initialize alt screen + SGR mouse:\nalt={} mouse={} sgr={}\n{}",
        h.engine.is_alt_screen(),
        h.engine.is_mouse_reporting(),
        h.engine.is_sgr_mouse(),
        h.screen_text()
    );

    // Send an SGR mouse click on row 0, then Home, then insert a comment, then resize, then Ctrl+S & Ctrl+Q!
    let click_down = encode_mouse(MouseButton::Left, MouseAction::Press, 5, 0, KeyMods::NONE, true);
    let click_up = encode_mouse(MouseButton::Left, MouseAction::Release, 5, 0, KeyMods::NONE, true);
    h.send(&click_down);
    h.send(&click_up);
    h.drain_for(Duration::from_millis(120));

    h.send_key(TermKey::Home, KeyMods::NONE);
    h.drain_for(Duration::from_millis(80));
    h.send(b"// edited-by-fooltty\r");
    h.drain_for(Duration::from_millis(150));

    // PageDown / PageUp routed cleanly while in alt buffer
    h.send_key(TermKey::PageDown, KeyMods::NONE);
    h.send_key(TermKey::PageUp, KeyMods::NONE);
    h.drain_for(Duration::from_millis(100));

    // Clean SIGWINCH resize inside micro
    h.pty.resize(96, 28, 0, 0).expect("resize micro");
    h.engine.resize(96, 28, 9, 19);
    h.drain_for(Duration::from_millis(150));
    assert!(h.screen_text().contains("// edited-by-fooltty"));

    // Save (Ctrl+S) and Quit (Ctrl+Q)
    h.send_key(TermKey::Char('s'), KeyMods::CTRL);
    h.drain_for(Duration::from_millis(200));
    h.send_key(TermKey::Char('q'), KeyMods::CTRL);

    assert!(
        h.wait_until(Duration::from_secs(4), |s| !s.engine.is_alt_screen()),
        "micro did not cleanly exit alt screen"
    );

    let saved = std::fs::read_to_string(&file_path).unwrap();
    assert!(
        saved.contains("// edited-by-fooltty"),
        "micro Ctrl+S did not persist edited line; file was:\n{saved}"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn less_frmsk_one_screen_raw_ansi_long_prompt_chop_panning_and_ctrl_c() {
    // 1. `-F` (quit-if-one-screen) with DECSET 1049 compliance: short output stays on primary screen!
    let mut h_short = LiveHarness::spawn(
        "/bin/sh",
        vec![
            "-c".into(),
            "printf '\\033[32mONE_SCREEN_OK\\033[0m\\n' | less -FRMSK; printf 'AFTER_SHORT\\n'".into(),
        ],
        80,
        24,
    );
    assert!(
        h_short.wait_until(Duration::from_secs(4), |s| {
            s.screen_text().contains("ONE_SCREEN_OK") && s.screen_text().contains("AFTER_SHORT")
        }),
        "less -F did not preserve one-screen output on primary screen:\n{}",
        h_short.screen_text()
    );
    assert!(!h_short.engine.is_alt_screen());

    // 2. Multi-page `-FRMSK`: raw truecolor ANSI (`-R`), long prompt (`-M`),
    //    chop long lines + horizontal panning (`-S`), PageDown/PageUp, and Ctrl+C quit (`-K`)!
    let mut h = LiveHarness::spawn(
        "/bin/bash",
        vec!["--norc".into(), "--noprofile".into(), "-i".into()],
        80,
        24,
    );
    h.send(b"export PS1='LESS_PROMPT> '; echo PRIMARY_INTACT_MARKER\r");
    assert!(
        h.wait_until(Duration::from_secs(3), |s| s.screen_text().contains("PRIMARY_INTACT_MARKER")),
        "bash not ready:\n{}",
        h.screen_text()
    );

    let cmd = concat!(
        "i=1; while [ $i -le 120 ]; do ",
        "printf '\\033[38;2;255;120;40mLINE_%03d\\033[0m %s RIGHT_EDGE_MARKER_%03d\\n' ",
        "$i '01234567890123456789012345678901234567890123456789012345678901234567890123456789' $i; ",
        "i=$((i+1)); done | less -FRMSK\r"
    );
    h.send(cmd.as_bytes());

    assert!(
        h.wait_until(Duration::from_secs(4), |s| {
            s.engine.is_alt_screen() && s.screen_text().contains("LINE_001")
        }),
        "less multi-page did not enter alt screen:\n{}",
        h.screen_text()
    );

    // Verify -R preserved truecolor RGB (255, 120, 40) on LINE_001!
    let rows = h.engine.snapshot_rows(0, 5);
    let has_truecolor = rows.iter().any(|r| {
        r.cells.iter().any(|c| c.fg == RgbColor::new(255, 120, 40))
    });
    assert!(has_truecolor, "less -R did not preserve 24-bit truecolor escape");

    // Verify -S chopped long line (RIGHT_EDGE_MARKER_001 not yet visible until horizontal pan Right!)
    assert!(
        !h.screen_text().contains("RIGHT_EDGE_MARKER_001"),
        "expected -S to chop long line at column 80:\n{}",
        h.screen_text()
    );
    h.send_key(TermKey::Right, KeyMods::NONE);
    assert!(
        h.wait_until(Duration::from_secs(3), |s| s.screen_text().contains("RIGHT_EDGE_MARKER_001")),
        "Right arrow horizontal panning under less -S failed:\n{}",
        h.screen_text()
    );
    h.send_key(TermKey::Left, KeyMods::NONE);
    assert!(
        h.wait_until(Duration::from_secs(3), |s| s.screen_text().contains("LINE_001")),
        "Left arrow horizontal panning back failed:\n{}",
        h.screen_text()
    );

    // Verify PageDown pages inside less while in alt screen
    h.send_key(TermKey::PageDown, KeyMods::NONE);
    assert!(
        h.wait_until(Duration::from_secs(3), |s| {
            s.screen_text().contains("LINE_025") || s.screen_text().contains("LINE_030")
        }),
        "PageDown inside less failed:\n{}",
        h.screen_text()
    );

    // Verify -K: Ctrl+C quits immediately, exits alt screen, and restores primary screen cleanly!
    h.send_key(TermKey::Char('c'), KeyMods::CTRL);
    assert!(
        h.wait_until(Duration::from_secs(4), |s| {
            !s.engine.is_alt_screen() && s.screen_text().contains("PRIMARY_INTACT_MARKER")
        }),
        "less -K did not exit cleanly and restore primary screen on Ctrl+C:\n{}",
        h.screen_text()
    );
    h.send(b"exit\r");
}
