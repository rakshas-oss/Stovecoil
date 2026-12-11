use stovecoil_core::{IntelligenceSnapshot, IntelligenceStore, IntelligenceStoreError};
use std::{fs, path::PathBuf, time::{SystemTime, UNIX_EPOCH}};

fn store_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir().join(format!("stovecoil-recovery-{label}-{}-{nonce}.json", std::process::id()))
}

fn remove_store_files(path: &PathBuf) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(path.with_file_name(format!(
        "{}.lock",
        path.file_name().unwrap().to_string_lossy()
    )));
}

#[test]
fn corrupt_and_truncated_committed_snapshots_fail_closed() {
    for (label, bytes) in [("corrupt", b"{not-json".as_slice()), ("truncated", b"{\"schema_version\":1".as_slice())] {
        let path = store_path(label);
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            IntelligenceStore::open(&path),
            Err(IntelligenceStoreError::CorruptSnapshot)
        ));
        remove_store_files(&path);
    }
}

#[test]
fn oversized_snapshot_is_rejected_before_deserialization() {
    let path = store_path("oversized");
    let file = fs::File::create(&path).unwrap();
    file.set_len(64 * 1024 * 1024 + 1).unwrap();
    assert!(matches!(
        IntelligenceStore::open(&path),
        Err(IntelligenceStoreError::SnapshotTooLarge)
    ));
    remove_store_files(&path);
}

#[test]
fn orphan_temporary_files_are_never_loaded_as_committed_state() {
    let path = store_path("orphan");
    let orphan = path.with_file_name(format!(
        ".{}.tmp-orphan",
        path.file_name().unwrap().to_string_lossy()
    ));
    fs::write(&orphan, b"{\"schema_version\":999}").unwrap();

    let (store, snapshot) = IntelligenceStore::open(&path).unwrap();
    assert_eq!(snapshot, IntelligenceSnapshot::default());
    store.commit(&snapshot).unwrap();
    drop(store);

    let (_reopened, loaded) = IntelligenceStore::open(&path).unwrap();
    assert_eq!(loaded, IntelligenceSnapshot::default());
    remove_store_files(&path);
    let _ = fs::remove_file(orphan);
}
