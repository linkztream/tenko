//! Every write of a DNS RRset row goes through `stage_put` or `stage_delete` in
//! `tenko-dns/src/zone/mod.rs`, which expect the revision the writer read; only the import
//! chunk still writes through `stage_put_unchecked`.
//!
//! The scan reads every crate's product sources (no `tests.rs`, `*_tests.rs` or file below a
//! `tests` directory, and no inline `#[cfg(test)] mod .. { .. }`) with all whitespace removed, so a call rustfmt
//! wrapped and a table named by its path (`tables::RRSETS`) are found too. Limits: a write
//! through a table held in a variable (the generic loop of `ZoneService::purge` over the
//! journal tables), an alias of `RRSETS`, a macro, or a brace inside a string or a character
//! of a test module (which ends the cut early or late) escapes it.

use std::path::{Path, PathBuf};

/// The two staging lines of `zone/mod.rs` that write the table itself.
const HELPERS: [&str; 2] = [
    "batch.put_typed(&RRSETS,&new.key(),new)",
    "batch.delete_typed(&RRSETS,&old.key())",
];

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

/// The source without its inline test modules, cut by counting braces, and without
/// whitespace.
fn product(text: &str) -> String {
    const MARK: &str = "#[cfg(test)]";
    let (mut out, mut rest) = (String::new(), text);
    while let Some(found) = rest.find(MARK) {
        let (before, after) = rest.split_at(found);
        out.push_str(before);
        let next = after.lines().nth(1).unwrap_or("").trim();
        if !(next.starts_with("mod ") && next.ends_with('{')) {
            out.push_str(MARK);
            rest = &after[MARK.len()..];
            continue;
        }
        let open = after.find('{').expect("the module's brace");
        let (mut depth, mut end) = (0usize, after.len());
        for (index, ch) in after[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + index + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out.chars().filter(|ch| !ch.is_whitespace()).collect()
}

/// Whether `text` at `at` starts with a path to `RRSETS` (`RRSETS`, `tables::RRSETS`, ..)
/// followed by `next`.
fn names_rrsets(text: &str, at: usize, next: &str) -> bool {
    let path: String = text[at..]
        .chars()
        .take_while(|ch| ch.is_alphanumeric() || *ch == '_' || *ch == ':')
        .collect();
    (path == "RRSETS" || path.ends_with("::RRSETS")) && text[at + path.len()..].starts_with(next)
}

/// The raw writes of the RRset table in a whitespace-free source.
fn raw_writes(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (call, next) in [
        (".put_typed(&", ","),
        (".delete_typed(&", ","),
        (".put(", ".name()"),
        (".delete(", ".name()"),
    ] {
        for (at, _) in text.match_indices(call) {
            if names_rrsets(text, at + call.len(), next) {
                found.push(text[at..].chars().take(60).collect());
            }
        }
    }
    found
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
        let in_tests = path.components().any(|part| part.as_os_str() == "tests");
        if in_tests || file == "tests.rs" || file.ends_with("_tests.rs") {
            continue;
        }
        let shown = path
            .strip_prefix(&crates)
            .unwrap_or(&path)
            .display()
            .to_string()
            .replace('\\', "/");
        let mut text = product(&std::fs::read_to_string(&path).expect("source"));
        if shown == "tenko-dns/src/zone/mod.rs" {
            for helper in HELPERS {
                assert!(text.contains(helper), "the helper line moved: {helper}");
                text = text.replacen(helper, "", 1);
            }
        }
        found.extend(
            raw_writes(&text)
                .into_iter()
                .map(|write| format!("{shown}: {write}")),
        );
        let calls = text.matches("stage_put_unchecked(").count()
            - text.matches("fnstage_put_unchecked(").count();
        if calls > 0 && shown != "tenko-dns/src/zone/mod.rs" {
            unchecked.push(shown);
        }
    }
    assert!(found.is_empty(), "raw RRset writes:\n{}", found.join("\n"));
    assert_eq!(
        unchecked,
        ["tenko-dns/src/zone/import.rs"],
        "unchecked RRset writes"
    );
}

/// The scan finds a wrapped call and a table named by its path.
#[test]
fn the_scan_finds_wrapped_and_path_named_writes() {
    let text = product(
        "fn f() {\n    batch\n        .put_typed(\n            &tables::RRSETS,\n            &key,\n        );\n    batch.delete(RRSETS.name().clone(), key);\n}\n#[cfg(test)]\nmod tests {\n    fn g() { batch.put_typed(&RRSETS, &k, v); }\n}\nfn h() { batch.delete_typed(&RRSETS, &k); }\n",
    );
    assert_eq!(raw_writes(&text).len(), 3, "{text}");
}
