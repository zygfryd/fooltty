use super::*;
use crate::pty::PtySpawnConfig;
use std::io::Read;

fn wait_for_output(io: &PtyIo, needle: &[u8], timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    while Instant::now() < deadline {
        match io.try_recv() {
            Some(PtyMsg::Output(chunk)) => {
                out.extend_from_slice(&chunk);
                io.recycle_buf(chunk);
                if out.windows(needle.len()).any(|w| w == needle) {
                    break;
                }
            }
            Some(_) => {}
            None => thread::sleep(Duration::from_millis(5)),
        }
    }
    out
}

#[test]
fn pty_io_sends_input_and_receives_output_through_reader_thread() {
    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec![
            "-c".into(),
            "IFS= read -r line; printf 'GOT:%s\\n' \"$line\"".into(),
        ],
        ..PtySpawnConfig::default()
    })
    .expect("spawn shell");
    let mut io = PtyIo::spawn(&pty, Arc::new(|| {}));
    assert!(io.send(&pty, b"hello writer\n"));

    let out = wait_for_output(&io, b"GOT:hello writer", Duration::from_secs(3));
    assert!(
        String::from_utf8_lossy(&out).contains("GOT:hello writer"),
        "unexpected PTY output: {:?}",
        String::from_utf8_lossy(&out)
    );

    io.stop();
}

#[test]
fn pty_io_stop_wakes_reader_thread_immediately() {
    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec!["-c".into(), "sleep 5".into()],
        ..PtySpawnConfig::default()
    })
    .expect("spawn sleeper");
    let mut io = PtyIo::spawn(&pty, Arc::new(|| {}));
    thread::sleep(Duration::from_millis(10));
    let started = Instant::now();
    io.stop();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(25),
        "expected fast stop() wake, took {elapsed:?}"
    );
}

#[test]
fn output_queue_recycles_and_zeroizes_buffers() {
    let q = PtyOutputQueue::new();
    let mut buf = q.take_read_buf();
    let ptr = buf.as_ptr();
    buf.extend_from_slice(b"sensitive data");
    let cap = buf.capacity();
    assert!(cap >= PTY_READ_CHUNK_BYTES);
    q.push_output(buf);

    let Some(PtyMsg::Output(received)) = q.try_recv(None) else {
        panic!("expected output chunk");
    };
    assert_eq!(received.as_slice(), b"sensitive data");
    assert_eq!(received.as_ptr(), ptr);
    q.recycle_read_buf(received);

    let reused = q.take_read_buf();
    assert_eq!(reused.as_ptr(), ptr);
    assert!(reused.is_empty());
    assert!(reused.capacity() >= PTY_READ_CHUNK_BYTES);
    // Verify recycled spare capacity was zeroized.
    let spare = unsafe { std::slice::from_raw_parts(reused.as_ptr(), 14) };
    assert!(spare.iter().all(|&b| b == 0), "recycled buffer must be zeroized");
}

#[test]
fn output_queue_pauses_and_resumes_for_backpressure_and_reports_exit_once() {
    let q = PtyOutputQueue::new();
    let big = Zeroizing::new(vec![b'a'; MAX_PTY_READ_QUEUE_BYTES]);
    q.push_output(big);
    assert!(q.is_read_paused());

    q.mark_exited();
    let Some(PtyMsg::Output(chunk)) = q.try_recv(None) else {
        panic!("expected queued output before exit");
    };
    assert_eq!(chunk.len(), MAX_PTY_READ_QUEUE_BYTES);
    assert!(!q.is_read_paused());

    assert!(matches!(q.try_recv(None), Some(PtyMsg::Exited)));
    assert!(q.try_recv(None).is_none(), "Exited must be reported only once");
}

#[test]
fn output_queue_pending_events_includes_control_events() {
    let q = PtyOutputQueue::new();
    assert!(!q.has_pending_events());

    q.mark_termios_changed();
    assert!(q.has_pending_events());
    assert!(matches!(q.try_recv(None), Some(PtyMsg::TermiosChanged)));
    assert!(!q.has_pending_events());

    q.mark_exited();
    assert!(q.has_pending_events());
    assert!(matches!(q.try_recv(None), Some(PtyMsg::Exited)));
    assert!(!q.has_pending_events());
}

#[test]
fn paused_reader_preserves_tail_after_child_hangup() {
    const MARKER: &[u8] = b"TAIL_MARKER";
    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec![
            "-c".into(),
            format!(
                "head -c {} /dev/zero; sleep 1; printf TAIL_MARKER",
                MAX_PTY_READ_QUEUE_BYTES
            ),
        ],
        ..PtySpawnConfig::default()
    })
    .expect("spawn shell");
    let mut io = PtyIo::spawn(&pty, Arc::new(|| {}));
    let deadline = Instant::now() + Duration::from_secs(15);
    while !io.output.is_read_paused() {
        assert!(Instant::now() < deadline, "reader never reached backpressure pause");
        thread::sleep(Duration::from_millis(5));
    }
    // Let the child write the tail marker and exit while the reader remains paused.
    thread::sleep(Duration::from_millis(1200));

    let mut total = 0usize;
    let mut tail = Vec::new();
    let mut saw_exit = false;
    while Instant::now() < deadline {
        match io.try_recv() {
            Some(PtyMsg::Output(chunk)) => {
                total += chunk.len();
                tail.extend_from_slice(&chunk);
                if tail.len() > MARKER.len() * 2 {
                    let keep_from = tail.len() - MARKER.len() * 2;
                    tail.drain(..keep_from);
                }
                io.recycle_buf(chunk);
            }
            Some(PtyMsg::TermiosChanged) => {}
            Some(PtyMsg::Exited) => {
                saw_exit = true;
                break;
            }
            None => thread::sleep(Duration::from_millis(5)),
        }
    }
    io.stop();
    assert!(saw_exit, "reader must report Exited after draining the tail");
    assert_eq!(total, MAX_PTY_READ_QUEUE_BYTES + MARKER.len());
    assert!(
        tail.windows(MARKER.len()).any(|window| window == MARKER),
        "tail marker must not be lost when paused PTY hangs up"
    );
}

#[test]
fn pty_io_queues_remains_on_full_pty_and_flushes_nonblocking() {
    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec!["-c".into(), "sleep 1".into()],
        ..PtySpawnConfig::default()
    })
    .expect("spawn shell");
    let (io, _sender) = PtyIo::new_test();

    let payload = vec![b'x'; 1024 * 1024];
    assert!(io.send(&pty, &payload));
    let pending = io.take_pending_bytes();
    assert!(!pending.is_empty(), "full PTY should queue the unwritten tail");
    assert!(payload.ends_with(&pending));
    assert!(io.pending_elapsed().is_none());

    {
        let mut state = io.write_queue.state.lock().unwrap();
        io.write_queue
            .push_locked(&mut state, Zeroizing::new(b"abc".to_vec()), 0);
    }
    assert!(io.pending_elapsed().is_some());
    assert!(io.pending_remaining(Duration::from_secs(10)).is_some());
    let fresh_pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec!["-c".into(), "sleep 1".into()],
        ..PtySpawnConfig::default()
    })
    .expect("spawn fresh shell");
    io.flush_nonblocking(&fresh_pty);
    // Fresh PTY input buffer accepts these bytes, so the queue drains immediately.
    assert!(io.pending_elapsed().is_none());
}

#[test]
fn send_owned_reuses_allocation_and_zeroizes_written_prefix_on_partial_write() {
    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec!["-c".into(), "sleep 1".into()],
        ..PtySpawnConfig::default()
    })
    .expect("spawn shell");
    let (io, _sender) = PtyIo::new_test();

    // Moderate buffer (<= 256 KiB): partial write keeps the same allocation with offset > 0
    // and zeroizes the already-written prefix.
    let buf = Zeroizing::new(vec![b'z'; 128 * 1024]);
    let ptr = buf.as_ptr();
    assert!(io.send_owned(&pty, buf));
    {
        let state = io.write_queue.state.lock().unwrap();
        assert_eq!(state.chunks.len(), 1);
        let chunk = &state.chunks[0];
        assert!(chunk.offset > 0, "expected partial direct write before WouldBlock");
        assert_eq!(chunk.data.as_ptr(), ptr, "expected zero-copy handoff into write queue");
        assert!(
            chunk.data[..chunk.offset].iter().all(|&b| b == 0),
            "written prefix must be zeroized"
        );
    }
    let taken = io.take_pending_bytes();
    assert!(!taken.is_empty());
    assert!(taken.iter().all(|&b| b == b'z'));
}

#[test]
fn take_pending_bytes_moves_single_zero_offset_chunk_without_copy() {
    let queue = PtyWriteQueue::new().unwrap();
    let payload = Zeroizing::new(b"move-me-without-copy".to_vec());
    let ptr = payload.as_ptr();
    {
        let mut state = queue.state.lock().unwrap();
        assert!(queue.push_locked(&mut state, payload, 0));
    }
    let taken = queue.take_pending_bytes();
    assert_eq!(taken.as_ptr(), ptr);
    assert_eq!(taken, b"move-me-without-copy");
    assert!(!queue.has_queued.load(Ordering::Acquire));
}

#[test]
fn write_queue_drains_chunks_in_order_and_wakes_reader() {
    let queue = PtyWriteQueue::new().unwrap();
    {
        let mut state = queue.state.lock().unwrap();
        queue.push_locked(&mut state, Zeroizing::new(b"hello ".to_vec()), 0);
        queue.push_locked(&mut state, Zeroizing::new(b"world".to_vec()), 0);
    }
    queue.signal_wake();
    let mut wake_buf = [0u8; 1];
    let wake_fd = queue.wake_read.as_raw_fd();
    assert_eq!(
        unsafe { libc::read(wake_fd, wake_buf.as_mut_ptr().cast(), wake_buf.len()) },
        1
    );

    let (writer, mut reader) = UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    assert!(!queue.drain(writer.as_raw_fd()));

    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    while got.len() < 11 {
        let n = reader.read(&mut buf).unwrap();
        assert!(n > 0);
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, b"hello world");
    let state = queue.state.lock().unwrap();
    assert_eq!(state.queued_bytes, 0);
    assert!(state.chunks.is_empty());
    assert!(!queue.has_queued.load(Ordering::Acquire));
}

#[test]
fn write_queue_tracks_stall_time_until_drained() {
    let queue = PtyWriteQueue::new().unwrap();
    assert!(queue.pending_elapsed().is_none());
    {
        let mut state = queue.state.lock().unwrap();
        queue.push_locked(&mut state, Zeroizing::new(b"x".to_vec()), 0);
        state.pending_since = Some(Instant::now() - Duration::from_millis(600));
    }
    assert!(queue.pending_elapsed().unwrap() >= Duration::from_millis(500));
    assert_eq!(queue.pending_remaining(Duration::from_millis(500)), Some(Duration::ZERO));

    let (writer, _reader) = UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    assert!(!queue.drain(writer.as_raw_fd()));
    assert!(queue.pending_elapsed().is_none());

    {
        let mut state = queue.state.lock().unwrap();
        queue.push_locked(&mut state, Zeroizing::new(b"abcdef".to_vec()), 2);
    }
    assert_eq!(queue.take_pending_bytes(), b"cdef");
    assert!(queue.pending_elapsed().is_none());
}
