//! Automatic storage housekeeping. Runs at the start of every command (one
//! cheap free-space query) so ordinary users never manage disk space by hand:
//! when the volume holding the node home runs low, regenerable data is dropped
//! (expired seed leases and the rebuildable inventory-verification cache)
//! and a plain-language warning goes to stderr. Unknown temporary-looking
//! files are retained; their names and age do not establish safe deletion.
//! Receipts, keys, journals and anything append-only are never touched.
use mini_durable::space::{self, SpaceLevel};
use std::path::Path;

/// Seed-pool housekeeper: expired leases and (when critical) the rebuildable
/// inventory-verification cache. Runs at a safe point, so it may take the pool
/// lock.
fn seed_housekeeper(home: &Path, level: SpaceLevel) {
    let pool = home.join("seed-pool");
    if !pool.is_dir() {
        return;
    }
    if let Ok(p) = mini_seed::Pool::open(&pool) {
        let _ = p.prune(crate::sequence::now_ms());
    }
    if level == SpaceLevel::Critical {
        let _ = std::fs::remove_file(pool.join("verified.json"));
    }
}

/// Free what is safely regenerable when space is short; warn the user.
pub(crate) fn housekeeping(home: &Path, _now_ms: u64) {
    space::register_housekeeper(seed_housekeeper);
    let report = space::housekeep(home);
    if report.before == SpaceLevel::Ok {
        return;
    }
    if let Some(w) = space::warning(home) {
        eprintln!("warning: {w}");
    }
}

/// `mini storage status`: plain report of free space and level.
pub(crate) fn status(home: &Path) -> String {
    let level = match space::level(home) {
        SpaceLevel::Ok => "ok",
        SpaceLevel::Low => "low",
        SpaceLevel::Critical => "critical",
    };
    match space::available(home) {
        Some(b) => format!("storage: {level}; {} MiB free", b / (1024 * 1024)),
        None => format!("storage: {level}; free space could not be determined"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reports_a_plain_level_and_housekeeping_is_safe_without_a_pool() {
        let dir = std::env::temp_dir();
        let line = status(&dir);
        assert!(line.starts_with("storage: "), "{line}");
        housekeeping(&dir.join("no-such-home"), 0);
    }
}
