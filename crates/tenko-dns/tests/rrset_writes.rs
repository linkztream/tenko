//! Every write of a DNS RRset row goes through `stage_put` or `stage_delete` in
//! `tenko-dns/src/zone/mod.rs`, which expect the revision the writer read; only the import
//! chunk still writes through `stage_put_unchecked`.
//!
//! Limit: the scan reads the product sources (each file up to its inline test module, and
//! no `tests.rs` or `*_tests.rs`) for the spelled-out table. A write through a table held in
//! a variable (the generic loop of `ZoneService::purge` over the journal tables), an alias
//! of `RRSETS` or a macro escapes it.

use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// The source up to its inline test module; a `#[cfg(test)] mod tests;` line does not end it.
fn product(text: &str) -> &str {
    let mut at = 0;
    while let Some(found) = text[at..].find("#[cfg(test)]") {
        let start = at + found;
        let next = text[start..].lines().nth(1).unwrap_or("").trim();
        if next.starts_with("mod ") && next.ends_with('{') {
            return &text[..start];
        }
        at = start + 1;
    }
    text
}

#[test]
fn rrset_rows_are_written_through_the_staging_helpers_only() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("crates") {
        let src = entry.expect("entry").path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let (mut found, mut unchecked) = (Vec::new(), Vec::new());
    for path in files {
        let file = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if file == "tests.rs" || file.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("source");
        let product = product(&text);
        let shown = path
            .strip_prefix(&crates)
            .unwrap_or(&path)
            .display()
            .to_string();
        let shown = shown.replace('\\', "/");
        for (index, line) in product.lines().enumerate() {
            let raw = line.contains("put_typed(&RRSETS") || line.contains("delete_typed(&RRSETS");
            let named = line.contains("RRSETS.name()")
                && (line.contains(".put(") || line.contains(".delete("));
            if (raw && shown != "tenko-dns/src/zone/mod.rs") || named {
                found.push(format!("{shown}:{}: {}", index + 1, line.trim()));
            }
            if line.contains("stage_put_unchecked(") && !line.contains("fn stage_put_unchecked") {
                unchecked.push(shown.clone());
            }
        }
    }
    assert!(found.is_empty(), "raw RRset writes:\n{}", found.join("\n"));
    unchecked.retain(|file| file != "tenko-dns/src/zone/mod.rs");
    assert_eq!(
        unchecked,
        ["tenko-dns/src/zone/import.rs"],
        "unchecked RRset writes"
    );
}
