use super::*;
use crate::pty::PtySpawnConfig;
use std::io::Read;

fn wait_for_output(rx: &mpsc::Receiver<PtyMsg>, needle: &[u8], timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(PtyMsg::Output(chunk)) => {
                out.extend_from_slice(&chunk);
                if out.windows(needle.len()).any(|w| w == needle) {
                    break;
                }
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    out
}

#[test]
fn pty_writer_sends_input_through_reader_thread() {
    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec![
            "-c".into(),
            "IFS= read -r line; printf 'GOT:%s\\n' \"$line\"".into(),
        ],
        ..PtySpawnConfig::default()
    })
    .expect("spawn shell");
    let (rx, stop, handle, writer) = spawn_pty_reader(&pty, Arc::new(|| {}));
    assert!(writer.send(&pty, b"hello writer\n"));

    let out = wait_for_output(&rx, b"GOT:hello writer", Duration::from_secs(3));
    assert!(
        String::from_utf8_lossy(&out).contains("GOT:hello writer"),
        "unexpected PTY output: {:?}",
        String::from_utf8_lossy(&out)
    );

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    drop(writer);
    drop(pty);
}

#[test]
fn pty_writer_queues_remains_on_full_pty_and_flushes_nonblocking() {
    let pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec!["-c".into(), "sleep 1".into()],
        ..PtySpawnConfig::default()
    })
    .expect("spawn shell");
    let queue = Arc::new(PtyWriteQueue::new().unwrap());
    let writer = PtyWriter { queue: Arc::clone(&queue) };

    let payload = vec![b'x'; 1024 * 1024];
    assert!(writer.send(&pty, &payload));
    let pending = writer.take_pending_bytes();
    assert!(!pending.is_empty(), "full PTY should queue the unwritten tail");
    assert!(payload.ends_with(&pending));
    assert!(writer.pending_elapsed().is_none());

    {
        let mut state = queue.state.lock().unwrap();
        state.chunks.push_back(QueuedChunk {
            data: Zeroizing::new(b"abc".to_vec()),
            offset: 0,
        });
        state.queued_bytes = 3;
        state.pending_since = Some(Instant::now());
    }
    assert!(writer.pending_elapsed().is_some());
    assert!(writer.pending_remaining(Duration::from_secs(10)).is_some());
    let fresh_pty = PtySession::spawn(&PtySpawnConfig {
        program: Some("/bin/sh".into()),
        args: vec!["-c".into(), "sleep 1".into()],
        ..PtySpawnConfig::default()
    })
    .expect("spawn fresh shell");
    writer.flush_nonblocking(&fresh_pty);
    // Fresh PTY input buffer accepts these bytes, so the queue drains immediately.
    assert!(writer.pending_elapsed().is_none());
    drop(fresh_pty);
    drop(writer);
    drop(pty);
}

#[test]
fn write_queue_drains_chunks_in_order_and_wakes_reader() {
    let queue = PtyWriteQueue::new().unwrap();
    {
        let mut state = queue.state.lock().unwrap();
        state.chunks.push_back(QueuedChunk {
            data: Zeroizing::new(b"hello ".to_vec()),
            offset: 0,
        });
        state.chunks.push_back(QueuedChunk {
            data: Zeroizing::new(b"world".to_vec()),
            offset: 0,
        });
        state.queued_bytes = 11;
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
}

#[test]
fn write_queue_tracks_stall_time_until_drained() {
    let queue = PtyWriteQueue::new().unwrap();
    assert!(queue.pending_elapsed().is_none());
    {
        let mut state = queue.state.lock().unwrap();
        state.chunks.push_back(QueuedChunk {
            data: Zeroizing::new(b"x".to_vec()),
            offset: 0,
        });
        state.queued_bytes = 1;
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
        state.chunks.push_back(QueuedChunk {
            data: Zeroizing::new(b"abcdef".to_vec()),
            offset: 2,
        });
        state.queued_bytes = 4;
        state.pending_since = Some(Instant::now());
    }
    assert_eq!(queue.take_pending_bytes(), b"cdef");
    assert!(queue.pending_elapsed().is_none());
}
