use super::*;

#[test]
fn caps_in_flight_connections_and_releases_on_drop() {
    let limit = ConnectionLimit::new();
    let slots: Vec<_> = (0..MAX_CONNECTIONS).map(|_| limit.try_acquire().unwrap()).collect();
    assert!(limit.try_acquire().is_none());
    drop(slots);
    assert!(limit.try_acquire().is_some());
}
