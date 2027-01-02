# fooltty — Agent Guide

Security-focused terminal emulator for Linux and macOS written in Rust, built on `alacritty_terminal` and `rune`. One window equals one session.

## Verification Commands

Run before committing any code change:

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Targeted runs:
- `cargo test -p term-core` — VT engine, OSC parsing, encrypted store, scrollback writer, PTY/IO, shell history, `compat_pty` integration tests
- `cargo test -p ssh-agent` — SSH agent wire protocol, proxy, and policy tests
- `cargo test -p fooltty` — headless Rune UI tests, render tests, session restore/live-reload tests, `--dump-*` CLI tests

Optional CPU-rendered PNG screenshot dump (see `crates/fooltty/src/ui_tests/render.rs`):
- `FOOLTTY_DUMP_PNG=/tmp/ui.png cargo test -p fooltty full_ui_cpu_render_snapshot`

## Workspace Structure

### `crates/term-core` (UI-independent terminal, PTY, and encrypted storage)
- `src/terminal/` — `TerminalEngine` wrapping `alacritty_terminal::Term` (`mod.rs`), passive OSC 133 command-block tracking (`osc133.rs`), compact VT replay snapshots (`snapshot.rs`), and the Konsole-matched pure-black `#000000` palette (`palette.rs`).
- `src/pty.rs`, `src/pty_io.rs` — POSIX `openpty` wrapper (`TIOCSWINSZ`, `tcgetattr`, `tcgetpgrp`, `FD_CLOEXEC`/exec handoff) and background reader/writer threads with backpressure and write-stall detection.
- `src/key_encode.rs` — keyboard and IME encoding (Kitty Keyboard Protocol, application cursor/keypad, LNM).
- `src/askpass.rs`, `src/process_info.rs`, `src/unix_socket.rs`, `src/conn_limit.rs` — per-window askpass Unix socket server, helper script, caller attribution (`/proc` / `proc_pidinfo`), and connection limits.
- `src/master_key.rs` — Argon2id `MasterKey` derivation and HKDF subkeys, zeroized on drop.
- `src/scrollback_store/` — exclusive session `flock`, password verifier, append-only zstd + AES-128-CTR + HMAC-SHA256 scrollback chunks, encrypted `cwd` and append-only `history`, plaintext `tab_order` and `window_layout`.
- `src/scrollback_writer.rs` — background persistence thread batching scrollback chunks, coalescing metadata writes, and mirroring live shell history to encrypted storage.
- `src/shell_history.rs` — per-tab isolated `bash` (`--rcfile`) and `zsh` (`ZDOTDIR`) command history materialized in `<runtime_dir>/h/`.
- `src/live_restart.rs` — Linux `memfd_create` binary + JSON state envelope for in-place `execve`.
- `src/runtime.rs`, `src/log.rs` — private `0700` runtime directory management and global diagnostic log ring buffer.

### `crates/ssh-agent`
- Per-tab SSH agent proxy (`proxy.rs`), upstream/managed backing agent (`upstream.rs`), SSH agent wire protocol parser (`protocol.rs`), and in-memory per-tab signing policies (`policy.rs`: `once`, `1m`, `1h`, `1d`, `1w`).

### `crates/fooltty` (Rune GUI application)
- `src/main.rs`, `src/dump.rs`, `src/sigusr1.rs` — CLI dispatch (`--session`, `--askpass`, `--dump-scrollback`, `--dump-history`, Linux `--restore-fd`), startup layout resolution, Rune `AppSpec` lifecycle, and Linux `execve` restart loop.
- `src/state/` — `AppState` and layout/spawn logic (`mod.rs`), `TabState` (`tab.rs`), budgeted per-frame PTY polling (`poll.rs`), named-session persistence plumbing (`session.rs`), cold restore & live reload (`restart.rs`), modal priority/grace state (`modal.rs`), and debounced scrollback search (`search.rs`).
- `src/input/` — keyboard capture/routing (`mod.rs`), modal key navigation (`modals.rs`), and pointer/mouse/selection/context-menu handling (`pointer.rs`).
- `src/view/` — Rune UI tree: root layout (`mod.rs`), sidebar (`sidebar.rs`), terminal viewport & split scrollback (`viewport.rs`), search bar (`search.rs`), status log tab (`status.rs`), modals (`modals.rs`), and reusable widgets (`widgets.rs`).
- `src/grid_render/`, `src/fonts.rs` — cached row rendering, box-drawing/block/Powerline vector glyphs, and bundled font metrics.
- `src/ui_tests/`, `tests/dump_cli.rs` — headless UI, keyboard, mouse, modal, search, session, startup, CPU render, and CLI tests.

## System-Wide Invariants

1. **Named vs. ephemeral sessions**:
   - Launching without `--session` persists nothing to disk.
   - Named sessions hold an exclusive `session.lock` (`flock`) and derive `MasterKey` in memory; never write scrollback or metadata before unlock.
   - On-disk state lives under `<XDG_STATE_HOME>/fooltty/sessions/<encoded-session>/` (`session.lock`, `verifier`, `tab_order`, `window_layout`, and `<tab_id>/` containing `<id>.<len>.fthy`, `cwd`, `history`).
2. **Runtime & secret boundaries**:
   - `MasterKey` never touches disk (transferred only via Linux `memfd` on live reload); sensitive plaintext buffers use `Zeroizing`.
   - Sockets, askpass helpers, and live shell histfiles live in a private `0700` `<runtime_dir>` (`tmpfs` on Linux) and are removed on normal exit.
   - SSH agent remembered policies and in-flight askpass/SSH prompts are memory-only and cleared/cancelled on tab close or live reload.
   - Security modals arm a 0.5s focus-steal input grace period (`MODAL_GRACE_SECS`), except the initial startup unlock prompt.
   - Never expose askpass tokens/sockets, `SSH_AUTH_SOCK`, or internal `FOOLTTY_*` wrapper env vars in terminal output or logs.
3. **Viewport & PTY separation**:
   - Split scrollback keeps the live prompt visible without resizing the PTY or sending `SIGWINCH`.
   - PTY reads/writes run on background threads with backpressure and a global per-frame drain budget prioritizing the active tab so noisy background tabs cannot starve input or rendering.
4. **Session restore & Linux live reload**:
   - Named-session window layout is resolved before window creation so cold scrollback replay runs at the final column width without reflow artifacts.
   - Linux live reload (`memfd_create` + `execve`) hands off open FDs (session lock, askpass listener, backing agent, per-tab PTY masters & SSH proxies) with `FD_CLOEXEC` toggled across `execve`, preserving both primary and alternate screen state.
5. **Testing & style conventions**:
   - Use `AppState::new_headless*` (`headless_no_pty = true`) for fast Rune UI tests.
   - Use `AppState::new_live(tmp_runtime_dir)` with an isolated `scrollback_state_home` in `std::env::temp_dir()` for live PTY and persistence tests, cleaning up temp directories and child processes on drop.
   - Preserve existing doc comments unrelated to your changes and keep `cargo clippy --workspace --all-targets -- -D warnings` clean.
