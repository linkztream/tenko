//! A step's write must enter the store's foreground queue, behind which the engine commits
//! its rerun: only the two background writers of the product call `propose_background`.
//! A scan of every crate's `src/` (tests are not scanned).

use std::{
    fs,
    path::{Path, PathBuf},
};

/// The `.rs` files under `dir`, recursively.
fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.map_while(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// `propose_background` is called only by the DHCP lease facts and the secondary
/// zone stamps; the store itself, which defines it, is not counted.
#[test]
fn only_the_two_background_writers_call_propose_background() {
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut callers = Vec::new();
    for entry in fs::read_dir(&crates)
        .expect("the crates")
        .map_while(Result::ok)
    {
        if entry.file_name() == "tenko-store" {
            continue;
        }
        let mut files = Vec::new();
        sources(&entry.path().join("src"), &mut files);
        for file in files {
            let text = fs::read_to_string(&file).expect("a source file");
            if text.contains("propose_background(") {
                let relative = file.strip_prefix(&crates).expect("under crates");
                callers.push(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    callers.sort();
    assert_eq!(
        callers,
        [
            "tenko-dhcp/src/lease/derived.rs",
            "tenko-dns/src/zone/secondary.rs"
        ]
    );
}
