# fooltty

A security-focused terminal emulator for Linux and macOS written in Rust, built on `alacritty_terminal` and `rune`. One window equals one session.

## Features

- **Vertical tab sidebar** with resizable width, drag-to-reorder tabs, unread bell badges, and security prompt indicators.
- **Split scrollback & search**: scrolling up splits the viewport so the live prompt stays visible at the bottom without resizing the PTY; built-in scrollback search supports regex and case-sensitivity toggles.
- **Modern terminal emulation**: Kitty Keyboard Protocol, X10/UTF-8/SGR mouse reporting (`Shift` for local selection), OSC 8 hyperlinks, OSC 133 semantic prompts (prompt-to-prompt jumping and Copy Command / Copy Output), bracketed paste, focus reporting, and bundled Fantasque Sans Mono Nerd Font.
- **Encrypted named sessions (`--session <name>`)**: password-protected persistent sessions that restore window size, sidebar width, tab order, working directories, encrypted scrollback, and isolated per-tab shell history (`bash` and `zsh`). Launching without `--session` is completely ephemeral.
- **Integrated per-tab SSH agent proxy**: gates signing requests per tab with caller attribution and in-memory allow/deny policies (`once`, `1m`, `1h`, `1d`, `1w`) that clear on tab close or restart.
- **Built-in askpass & secure input**: intercepts `SSH_ASKPASS` / `GIT_ASKPASS` / `SUDO_ASKPASS` and local no-echo PTY password prompts with a centered secure-input overlay and focus-steal protection.
- **Live restart (Linux)**: `Ctrl+Shift+R` or `SIGUSR1` restarts the binary in place while keeping running shells and terminal state alive in memory.

## Usage

```sh
# Ephemeral session (nothing persisted)
fooltty

# Encrypted persistent named session
fooltty --session work

# Decrypt persisted scrollback or command history to stdout
fooltty --dump-scrollback --session work --tab 1
fooltty --dump-history --session work --tab 1
```

Run `fooltty --help` for all CLI flags.

## Keyboard Shortcuts

| Action | Linux | macOS |
|---|---|---|
| New / close tab | `Ctrl+Shift+T` / `Ctrl+Shift+W` | `Ctrl+Shift+T` / `Ctrl+Shift+W` |
| Next / previous tab | `Ctrl+Tab` / `Ctrl+Shift+Tab` | `Ctrl+Tab` / `Ctrl+Shift+Tab` |
| Search scrollback | `Ctrl+Shift+F` | `Cmd+F` |
| Next / previous match | `F3` / `Shift+F3` | `Cmd+G` / `Cmd+Shift+G` |
| Toggle regex / match case | `Left Alt+X` / `Left Alt+C` | `Left Alt+X` / `Left Alt+C` |
| Copy / paste | `Ctrl+Shift+C` / `Ctrl+Shift+V` | `Cmd+C` / `Cmd+V` |
| Copy / paste (PRIMARY) | `Ctrl+Insert` / `Shift+Insert` | — |
| Copy last command output (OSC 133) | `Ctrl+Shift+O` | `Cmd+Shift+O` |
| Previous / next prompt (OSC 133) | `Ctrl+Shift+Up` / `Ctrl+Shift+Down` | `Cmd+Up` / `Cmd+Down` |
| Scrollback page up / down | `PageUp` / `PageDown` | `PageUp` / `PageDown` |
| Return to live view | `Shift+End` | `Shift+End` |
| Live restart in place | `Ctrl+Shift+R` | — |

## Building & Testing

Requires a Rust toolchain supporting the 2024 edition.

```sh
cargo build --release
cargo test --workspace
```

On macOS, build an unsandboxed `.app` bundle via `rune`:

```sh
APPLE_SIGN_IDENTITY="fooltty-local-dev" rune bundle
```

## License

GNU General Public License v3.0 or later ([`LICENSE`](LICENSE)).  
Bundled font files in `assets/fonts/` are licensed under SIL OFL 1.1 ([`assets/fonts/OFL.txt`](assets/fonts/OFL.txt)).
