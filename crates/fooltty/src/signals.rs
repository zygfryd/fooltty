//! Linux `SIGUSR1` live-restart signal handling using an async-signal-safe self-pipe
//! and a lightweight watcher thread that calls Rune's `Waker` so `kill -USR1 <pid>`
//! triggers live restart immediately even when the window is completely idle.

#[cfg(target_os = "linux")]
mod imp {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::thread;

    use rune::Waker;

    static SIGUSR1_FLAG: AtomicBool = AtomicBool::new(false);
    static PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
    static WATCHER_STARTED: AtomicBool = AtomicBool::new(false);
    static CURRENT_WAKER: Mutex<Option<Waker>> = Mutex::new(None);

    extern "C" fn handle_sigusr1(_sig: libc::c_int) {
        SIGUSR1_FLAG.store(true, Ordering::SeqCst);
        let fd = PIPE_WRITE_FD.load(Ordering::Relaxed);
        if fd >= 0 {
            let b: u8 = 1;
            // SAFETY: `write(2)` on a non-blocking pipe FD is async-signal-safe (POSIX).
            unsafe {
                let _ = libc::write(fd, (&b as *const u8).cast(), 1);
            }
        }
    }

    pub fn install() {
        let mut fds = [-1i32; 2];
        // SAFETY: `pipe2` with `O_CLOEXEC | O_NONBLOCK` ensures neither FD leaks across execve.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0 {
            let read_fd = fds[0];
            PIPE_WRITE_FD.store(fds[1], Ordering::SeqCst);
            if !WATCHER_STARTED.swap(true, Ordering::SeqCst) {
                let _ = thread::Builder::new()
                    .name("fooltty-sigusr1".into())
                    .spawn(move || {
                        let mut buf = [0u8; 32];
                        loop {
                            let mut pfd = libc::pollfd {
                                fd: read_fd,
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
                            if rc <= 0 {
                                continue;
                            }
                            while unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), buf.len()) }
                                > 0
                            {}
                            if let Some(w) = CURRENT_WAKER.lock().unwrap().as_ref() {
                                w();
                            }
                        }
                    });
            }
        }

        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle_sigusr1 as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = libc::SA_RESTART;
            libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
        }
    }

    pub fn set_waker(waker: Waker) {
        *CURRENT_WAKER.lock().unwrap() = Some(waker);
    }

    pub fn take_sigusr1() -> bool {
        SIGUSR1_FLAG.swap(false, Ordering::SeqCst)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use rune::Waker;
    pub fn install() {}
    pub fn set_waker(_waker: Waker) {}
    pub fn take_sigusr1() -> bool {
        false
    }
}

pub use imp::{install, set_waker, take_sigusr1};
