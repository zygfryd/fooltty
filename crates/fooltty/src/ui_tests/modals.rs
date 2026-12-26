use super::*;

#[test]
fn secure_input_overlay_enforces_grace_period_supports_tab_navigation_and_os_editing() {
    use crate::state::SecureModalFocus;

    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;
    // Open a second tab so we can verify tab-switch focus handoff & grace arming too.
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);

    rt.update(|s, _| {
        s.tabs[0].termios_password_active = true;
        s.tabs[0].termios_caller = Some(CallerAttribution {
            pid: 4242,
            exe_path: "sudo".into(),
            cmdline: "sudo apt update".into(),
            is_setuid_fallback: true,
        });
        s.tabs[0].secure_edit = rune::TextEdit::new("hunter2");
    });
    // Cycle up from tab 2 to tab 1 -> overlay appears & arms 0.5s input grace period
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab_id, tab1_id);
    assert!(rt.find("secure-input-card").is_some());
    assert!(
        rt.find("secure-asterisk-preview").is_none(),
        "redundant asterisk preview row must be removed in favor of native .secure() masking"
    );
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_some());
    assert!(rt.state.is_modal_in_grace());
    assert!(rt.find("modal-grace-badge").is_some());

    // During the 0.5s grace period, Enter, Esc, Tab, and typing are ALL disabled!
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("secure-input-card").is_some(), "grace must block accidental submit/dismiss");
    assert_eq!(rt.state.active_tab().unwrap().secure_edit.text, "hunter2");
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::Input);

    // Once 0.5s elapses, grace clears and input/navigation work cleanly.
    advance_past_modal_grace(&mut rt);
    assert!(!rt.state.is_modal_in_grace());
    assert!(rt.find("modal-grace-badge").is_none());

    // Standard OS Ctrl+C inside text input must NOT cancel the modal!
    rt.key(KeyEvent { key: Key::Command('c'), mods: Mods::CTRL });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("secure-input-card").is_some(), "Ctrl+C in text input must not cancel modal");

    // Standard OS selection (Ctrl+A + Backspace) works natively inside the text input!
    rt.key(KeyEvent { key: Key::Command('a'), mods: Mods::CTRL });
    rt.key(KeyEvent { key: Key::Backspace, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().secure_edit.text, "");
    let secure_text = |rt: &Runtime<AppState>| {
        rt.tree
            .iter_nodes()
            .find(|n| n.key.as_deref() == Some("secure-input"))
            .and_then(|n| n.text())
            .map(|t| t.content.to_string())
            .unwrap_or_default()
    };
    assert_eq!(secure_text(&rt), "");

    // Single keystroke must render a single bullet, NOT Rune's 12-dot multiline constant mask.
    rt.key(KeyEvent { key: Key::Text("a".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().secure_edit.text, "a");
    assert_eq!(secure_text(&rt), "•");

    rt.key(KeyEvent { key: Key::Command('a'), mods: Mods::CTRL });
    rt.key(KeyEvent { key: Key::Backspace, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Text("secret".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().secure_edit.text, "secret");
    assert_eq!(secure_text(&rt), "••••••");

    assert!(rt.find("secure-interrupt").is_some());

    // Tab cycles Input -> ToggleVisibility -> InterruptButton -> CancelButton -> SubmitButton -> Input
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::ToggleVisibility);
    // Enter on ToggleVisibility activates that focused button (toggles Show/Hide, does NOT submit!)
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.active_tab().unwrap().secure_show_plain);
    assert!(rt.find("secure-input-card").is_some());

    // Tab -> InterruptButton, then Right -> CancelButton, then Left -> InterruptButton; Enter interrupts!
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::InterruptButton);
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::CancelButton);
    rt.key(KeyEvent { key: Key::Left, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.secure_modal_focus, SecureModalFocus::InterruptButton);
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("secure-input-card").is_none());
    assert!(rt.state.active_tab().unwrap().secure_edit.text.is_empty());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_none());
}

#[test]
fn ssh_sign_modal_enforces_grace_period_tab_arrows_and_focused_button_enter() {
    use crate::state::SshModalFocus;

    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;

    let make_req = |id: u64, blob: &[u8]| {
        PendingSignRequest::new_for_test(
            id,
            tab1_id,
            CallerAttribution {
                pid: 8192,
                exe_path: "/usr/bin/ssh".into(),
                cmdline: "ssh -A deploy@prod-eu-1.internal".into(),
                is_setuid_fallback: false,
            },
            SshKeyDetails {
                key_blob: blob.to_vec(),
                key_type: "ssh-ed25519".into(),
                sha256_fingerprint: "SHA256:k8xQ2vJ0R1pLm9cN4bT6wY3zF5hD7sA2uE1qW0rV8iK".into(),
                comment: "zygfryd@workstation".into(),
            },
        )
    };

    let (req1, rx1) = make_req(1, b"ed25519-key-blob-1");
    let (req2, rx2) = make_req(2, b"ed25519-key-blob-2");
    let (req3, rx3) = make_req(3, b"ed25519-key-blob-3");

    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.ssh_sign_queue.push(req1);
        tab.ssh_sign_queue.push(req2);
        tab.ssh_sign_queue.push(req3);
        s.sync_modal_transition();
    });
    rt.frame(1.0 / 60.0);

    assert!(rt.find("ssh-sign-card").is_some());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_some());
    for dur in RememberDuration::ALL {
        assert!(rt.find(&format!("ssh-rem-{}", dur.label())).is_some());
    }

    // 0.5s grace blocks immediate accidental Enter on fresh SSH signature modal!
    assert!(rt.state.is_modal_in_grace());
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 3);

    advance_past_modal_grace(&mut rt);

    // Step RememberDuration via Right arrow twice: once -> 1m -> 1h
    assert_eq!(rt.state.ssh_modal_focus, SshModalFocus::RememberGroup);
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().ssh_remember, RememberDuration::OneHour);

    // Enter while focused on RememberGroup triggers default submit (Accept) & advances to req2
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(rx1.recv().unwrap());
    assert_eq!(rt.state.active_tab().unwrap().ssh_remember, RememberDuration::Once);
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 2);

    // Advancing to req2 arms a FRESH 0.5s grace period so double-Enter never approves req2!
    assert!(rt.state.is_modal_in_grace());
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 2);

    advance_past_modal_grace(&mut rt);

    // Tab -> DenyButton; Right -> AcceptButton; Left -> DenyButton; Enter activates Deny!
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.ssh_modal_focus, SshModalFocus::DenyButton);
    rt.key(KeyEvent { key: Key::Right, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.ssh_modal_focus, SshModalFocus::AcceptButton);
    rt.key(KeyEvent { key: Key::Left, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.ssh_modal_focus, SshModalFocus::DenyButton);
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(!rx2.recv().unwrap());
    assert_eq!(rt.state.active_tab().unwrap().ssh_sign_queue.len(), 1);

    // Wait out grace on req3, then Esc denies cleanly and closes modal + removes key icon
    advance_past_modal_grace(&mut rt);
    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert!(!rx3.recv().unwrap());
    assert!(rt.find("ssh-sign-card").is_none());
    assert!(rt.find(&format!("tab-key-{tab1_id}")).is_none());
}

#[test]
fn stale_front_sign_request_does_not_apply_decision_to_next_request() {
    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;
    let make_req = |id: u64, blob: &[u8]| {
        PendingSignRequest::new_for_test(
            id,
            tab1_id,
            CallerAttribution {
                pid: 8192,
                exe_path: "/usr/bin/ssh".into(),
                cmdline: "ssh deploy@prod".into(),
                is_setuid_fallback: false,
            },
            SshKeyDetails {
                key_blob: blob.to_vec(),
                key_type: "ssh-ed25519".into(),
                sha256_fingerprint: "SHA256:test".into(),
                comment: "test".into(),
            },
        )
    };
    let (req1, rx1) = make_req(1, b"stale-key");
    let (req2, rx2) = make_req(2, b"next-key");
    req1.force_disconnected_for_test();
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.ssh_sign_queue.push(req1);
        tab.ssh_sign_queue.push(req2);
        s.sync_modal_transition();
    });

    rt.update(|s, _| s.resolve_ssh_sign_request(true, RememberDuration::OneHour));

    assert!(matches!(rx1.try_recv(), Ok(false)), "stale front must be denied");
    assert!(rx2.try_recv().is_err(), "next request must not be auto-resolved");
    let tab = rt.state.active_tab().unwrap();
    assert_eq!(tab.ssh_sign_queue.len(), 1);
    assert_eq!(tab.ssh_sign_queue.front().unwrap().id, 2);
}

#[test]
fn ssh_remember_policy_is_strictly_per_tab_and_cleared_on_tab_close() {
    use std::path::PathBuf;
    use std::sync::Arc;
    use ssh_agent::{BackingSshAgent, SshAgentHub};

    let mut state = AppState::new_headless_unlocked(80, 24);
    state.ssh_hub = Some(SshAgentHub::new(
        BackingSshAgent::from_inherited(PathBuf::from("/tmp/fto-modal-policy-test"), None),
        Arc::new(|| {}),
    ));
    let tab1_id = state.tabs[0].id;
    let tab2_id = state.spawn_tab_below_active(None).expect("spawn tab 2");
    state.focus_tab(tab1_id);

    let key_blob = b"shared-deploy-key".to_vec();
    let make_req = |id: u64, tab_id: u64| {
        PendingSignRequest::new_for_test(
            id,
            tab_id,
            CallerAttribution {
                pid: 4242,
                exe_path: "/usr/bin/ssh".into(),
                cmdline: "ssh deploy@prod".into(),
                is_setuid_fallback: false,
            },
            SshKeyDetails {
                key_blob: key_blob.clone(),
                key_type: "ssh-ed25519".into(),
                sha256_fingerprint: "SHA256:shared".into(),
                comment: "deploy".into(),
            },
        )
    };
    let (r1a, rx1a) = make_req(1, tab1_id);
    let (r1b, rx1b) = make_req(2, tab1_id);
    let (r2, rx2) = make_req(3, tab2_id);
    state.tabs.iter_mut().find(|t| t.id == tab1_id).unwrap().ssh_sign_queue.push(r1a);
    state.tabs.iter_mut().find(|t| t.id == tab1_id).unwrap().ssh_sign_queue.push(r1b);
    state.tabs.iter_mut().find(|t| t.id == tab2_id).unwrap().ssh_sign_queue.push(r2);

    // Accepting with RememberDuration::OneHour on tab 1 resolves tab 1's queued request
    // for the same key, but MUST NOT resolve tab 2's request or authorize tab 2.
    state.resolve_ssh_sign_request(true, RememberDuration::OneHour);
    assert_eq!(rx1a.try_recv().ok(), Some(true));
    assert_eq!(rx1b.try_recv().ok(), Some(true));
    assert!(
        rx2.try_recv().is_err(),
        "tab 1's remembered accept must never auto-approve tab 2"
    );
    assert_eq!(
        state.tabs.iter().find(|t| t.id == tab2_id).unwrap().ssh_sign_queue.len(),
        1
    );
    let hub = state.ssh_hub.as_ref().unwrap();
    assert_eq!(hub.lookup_policy(tab1_id, &key_blob), Some(true));
    assert_eq!(hub.lookup_policy(tab2_id, &key_blob), None);

    // Closing tab 1 revokes its cached policy immediately.
    state.close_tab(tab1_id);
    assert_eq!(
        state.ssh_hub.as_ref().unwrap().lookup_policy(tab1_id, &key_blob),
        None
    );
}

#[test]
fn askpass_fifo_queue_displays_count_and_advances_with_fresh_grace_period() {
    use term_core::askpass::PendingAskpass;

    let mut rt = make_headless_app();
    let tab1_id = rt.state.tabs[0].id;
    let caller = CallerAttribution {
        pid: 9001,
        exe_path: "/usr/bin/ssh".into(),
        cmdline: "ssh git@example.com".into(),
        is_setuid_fallback: false,
    };
    let (r1, rx1, _d1) = PendingAskpass::new_for_test(
        10,
        tab1_id,
        "Enter passphrase for key '/home/u/.ssh/id_ed25519':".into(),
        caller.clone(),
    );
    let (r2, rx2, _d2) = PendingAskpass::new_for_test(
        11,
        tab1_id,
        "Are you sure you want to continue connecting (yes/no)?".into(),
        caller,
    );

    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.askpass_queue.push(r1);
        tab.askpass_queue.push(r2);
        tab.reset_secure_input_for_current_prompt();
        s.sync_modal_transition();
    });
    rt.frame(1.0 / 60.0);

    // Wait out initial 0.5s grace -> queue badge "1 of 2 queued" appears, secret prompt is masked
    advance_past_modal_grace(&mut rt);
    assert!(rt.find("askpass-queue-badge").is_some());
    assert!(!rt.state.active_tab().unwrap().secure_show_plain);
    assert!(
        rt.find("secure-interrupt").is_some(),
        "Interrupt (^C) button must be available on askpass prompts"
    );

    // Type secret for request 1 and submit via Enter
    rt.key(KeyEvent { key: Key::Text("pass1".into()), mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rx1.recv().unwrap().as_deref(), Some("pass1"));
    assert_eq!(rt.state.active_tab().unwrap().askpass_queue.len(), 1);

    // Advancing to request 2 switches to non-secret plaintext mode AND arms a FRESH 0.5s grace period!
    assert!(rt.state.active_tab().unwrap().secure_show_plain);
    assert!(rt.state.is_modal_in_grace());
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        rt.state.active_tab().unwrap().askpass_queue.len(),
        1,
        "fresh grace period must block accidental double-Enter on queued askpass"
    );

    advance_past_modal_grace(&mut rt);
    rt.key(KeyEvent { key: Key::Text("yes".into()), mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rx2.recv().unwrap().as_deref(), Some("yes"));
    assert!(rt.find("secure-input-card").is_none());

    // Interrupt (^C) on askpass cancels all queued prompts in one action.
    let c2 = CallerAttribution {
        pid: 9002,
        exe_path: "/usr/bin/ssh".into(),
        cmdline: "ssh user@host".into(),
        is_setuid_fallback: false,
    };
    let (r3, rx3, _d3) = PendingAskpass::new_for_test(12, tab1_id, "user@host's password:".into(), c2.clone());
    let (r4, rx4, _d4) = PendingAskpass::new_for_test(13, tab1_id, "user@host's password:".into(), c2);
    rt.update(|s, _| {
        let tab = s.active_tab_mut().unwrap();
        tab.askpass_queue.push(r3);
        tab.askpass_queue.push(r4);
        tab.reset_secure_input_for_current_prompt();
        s.sync_modal_transition();
    });
    rt.frame(1.0 / 60.0);
    advance_past_modal_grace(&mut rt);
    // Tab: Input -> ToggleVisibility -> InterruptButton
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rx3.recv().unwrap(), None);
    assert_eq!(rx4.recv().unwrap(), None);
    assert!(rt.state.active_tab().unwrap().askpass_queue.is_empty());
    assert!(rt.find("secure-input-card").is_none());
}

#[test]
fn window_close_confirmation_prompts_guards_input_and_respects_session_end() {
    use crate::state::CloseConfirmFocus;
    use rune::{QuitReason, QuitResponse};

    let mut rt = make_headless_app();
    // Spawn a second tab so the prompt reports 2 open tabs.
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.tabs.len(), 2);

    // Interactive quit/close request defers closing and opens the confirmation modal.
    rt.update(|s, tx| {
        assert_eq!(
            crate::on_quit_request(s, QuitReason::User, tx),
            QuitResponse::Defer
        );
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.close_confirm, Some(CloseConfirmFocus::CancelButton));
    assert!(rt.find("close-confirm-card").is_some());
    assert!(rt.state.is_modal_in_grace());
    assert!(rt.find("modal-grace-badge").is_some());
    assert!(!rt.state.should_close_window);

    // A second interactive quit/close request while the prompt is open stays deferred.
    rt.update(|s, tx| {
        assert_eq!(
            crate::on_quit_request(s, QuitReason::User, tx),
            QuitResponse::Defer
        );
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.state.close_confirm.is_some());
    assert!(!rt.state.should_close_window);

    // During the 0.5s grace period, Esc, Tab, Enter, shortcuts, and typing are all blocked.
    rt.state.tabs[0].test_pty_writes.borrow_mut().clear();
    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.key(KeyEvent { key: Key::Command('t'), mods: Mods::CTRL | Mods::SHIFT });
    rt.key(KeyEvent { key: Key::Text("x".into()), mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.close_confirm, Some(CloseConfirmFocus::CancelButton));
    assert_eq!(rt.state.tabs.len(), 2, "close confirmation must block Ctrl+Shift+T");
    assert!(
        rt.state.tabs[0].test_pty_writes.borrow().is_empty(),
        "keys while close confirmation is open must not leak to PTY"
    );

    // After grace: default focus is Cancel, so plain Enter cancels without closing.
    advance_past_modal_grace(&mut rt);
    assert!(!rt.state.is_modal_in_grace());
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.close_confirm, None);
    assert!(rt.find("close-confirm-card").is_none());
    assert!(!rt.state.should_close_window);

    // Works over the Status tab too; Esc cancels cleanly.
    rt.update(|s, tx| {
        s.open_status_tab();
        assert_eq!(
            crate::on_quit_request(s, QuitReason::User, tx),
            QuitResponse::Defer
        );
    });
    rt.frame(1.0 / 60.0);
    assert!(rt.find("close-confirm-card").is_some());
    advance_past_modal_grace(&mut rt);
    rt.key(KeyEvent { key: Key::Escape, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.close_confirm, None);
    assert!(!rt.state.should_close_window);

    // Tab/Right focuses Close Window; Enter confirms close.
    rt.update(|s, tx| {
        s.close_status_tab();
        assert_eq!(
            crate::on_quit_request(s, QuitReason::User, tx),
            QuitResponse::Defer
        );
    });
    rt.frame(1.0 / 60.0);
    advance_past_modal_grace(&mut rt);
    rt.key(KeyEvent { key: Key::Tab, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.close_confirm, Some(CloseConfirmFocus::CloseButton));
    rt.key(KeyEvent { key: Key::Enter, mods: Mods::NONE });
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.close_confirm, None);
    assert!(rt.state.should_close_window);

    // OS logout/shutdown (SessionEnd) and startup-locked states must bypass confirmation.
    let mut rt2 = make_headless_app();
    rt2.update(|s, tx| {
        assert_eq!(
            crate::on_quit_request(s, QuitReason::SessionEnd, tx),
            QuitResponse::Quit
        );
        assert_eq!(s.close_confirm, None);
    });

    let mut spec = AppSpec::new(
        "fooltty-close-confirm-locked",
        (1000.0, 640.0),
        || AppState::new_headless_session(80, 24, "work"),
        root_view,
    );
    spec.fonts = BUNDLED_FONTS;
    spec.families = (TERMINAL_FONT_FAMILY, TERMINAL_FONT_FAMILY);
    let mut locked_rt = App::new(spec).headless_runtime((1000.0, 640.0), Env::new(true, 1.0));
    locked_rt.frame(0.0);
    assert!(locked_rt.state.is_startup_locked());
    locked_rt.update(|s, tx| {
        assert_eq!(
            crate::on_quit_request(s, QuitReason::User, tx),
            QuitResponse::Quit
        );
        assert_eq!(s.close_confirm, None);
    });
}
