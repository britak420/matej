//! A separate integration-test process gives atomic_replace its first sequence
//! number without coupling this fault injection to parallel unit-test ordering.
use std::fs;

#[test]
fn temp_collision_preserves_existing_file_and_committed_state() {
    let root = std::env::temp_dir().join(format!(
        "mini-durable-collision-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let state = root.join("state");
    let collision = root.join(format!("state.{}-0.tmp", std::process::id()));
    fs::write(&state, b"committed state").unwrap();
    fs::write(&collision, b"existing recovery data").unwrap();

    let error = mini_durable::atomic_replace(&state, b"new state").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&state).unwrap(), b"committed state");
    assert_eq!(fs::read(&collision).unwrap(), b"existing recovery data");

    // The next attempt uses a fresh name and must not remove the collision.
    mini_durable::atomic_replace(&state, b"new state").unwrap();
    assert_eq!(fs::read(&state).unwrap(), b"new state");
    assert_eq!(fs::read(&collision).unwrap(), b"existing recovery data");
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    fs::remove_dir_all(root).unwrap();
}
