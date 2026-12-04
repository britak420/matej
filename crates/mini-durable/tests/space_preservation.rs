//! Exercise the public low-space path without filling the host filesystem.
use std::fs::{self, File};
use std::time::{Duration, SystemTime};

#[test]
fn failed_space_reservation_preserves_old_files_and_live_stages() {
    let root = std::env::temp_dir().join(format!(
        "mini-space-preservation-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(root.join("nested")).unwrap();
    let old = SystemTime::now() - Duration::from_secs(3600);
    let files = [
        (root.join("report.123-4.tmp"), b"user document".as_slice()),
        (
            root.join("nested/state.456-7.tmp"),
            b"recovery evidence".as_slice(),
        ),
        (root.join("state"), b"committed state".as_slice()),
    ];
    for (path, bytes) in &files {
        fs::write(path, bytes).unwrap();
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
    let stage = root.join(format!("state.{}-0.tmp", std::process::id()));
    fs::write(&stage, b"live staged state").unwrap();
    let open_stage = File::options().write(true).open(&stage).unwrap();
    open_stage.set_modified(old).unwrap();
    assert!(
        mini_durable::space::available(&root).is_some(),
        "this regression requires a real free-space query"
    );

    // An impossible reservation invokes all default reclaimers even on a
    // healthy disk. Neither file age nor a PID-shaped name proves ownership.
    let error = mini_durable::space::ensure_space(&root.join("next"), u64::MAX)
        .expect_err("an impossible reservation must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
    let _ = mini_durable::space::housekeep(&root);
    for (path, bytes) in &files {
        assert_eq!(fs::read(path).unwrap(), *bytes, "{}", path.display());
    }
    assert_eq!(fs::read(&stage).unwrap(), b"live staged state");
    drop(open_stage);
    fs::remove_dir_all(root).unwrap();
}
