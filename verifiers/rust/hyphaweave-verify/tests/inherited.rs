// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! The archived version 1 inputs for canonical JSON and the zip structure,
//! with the answers of `archive/v1/inherited.json` (`tools/v2/gen_inherited.py`).
//! The receipts of the table are in the unit tests of `v2::receipt`.

use std::path::PathBuf;

use hyphaweave_verify::json;
use hyphaweave_verify::value::{Object, Value};
use hyphaweave_verify::zip;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// Runs `judge` over the entries of one layer and returns how many there are.
fn run(layer: &str, judge: impl Fn(&[u8]) -> &'static str) -> usize {
    let table = std::fs::read(root().join("archive/v1/inherited.json")).expect("table");
    let table = json::parse_value(&table).expect("JSON");
    let entries: Vec<&Object> = table
        .as_array()
        .expect("array")
        .iter()
        .filter_map(Value::as_object)
        .filter(|entry| entry.get_str("layer") == Some(layer))
        .collect();
    let mut wrong = Vec::new();
    for entry in &entries {
        let file = entry.get_str("file").expect("file");
        let found = judge(&std::fs::read(root().join(file)).expect("input"));
        if entry.get_str("expected") != Some(found) {
            wrong.push(format!("{file}: {found}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    entries.len()
}

#[test]
fn json_files() {
    let count = run("json", |bytes| {
        match json::parse_canonical_object(bytes, 1 << 20) {
            Ok(object) => {
                let mut written = json::canonical_object_bytes(&object);
                if bytes.ends_with(b"\n") {
                    written.push(b'\n');
                }
                assert_eq!(written, bytes);
                "ok"
            }
            // The table's one array: canonical, but no object.
            Err("E_JSON_INVALID") if json::parse_value(bytes).is_ok() => "ok",
            Err(code) => code,
        }
    });
    assert!(count >= 200, "{count}");
}

#[test]
fn zip_archives() {
    let count = run("zip", |bytes| {
        let archive = match zip::open(bytes) {
            Ok(archive) => archive,
            Err(code) => return code,
        };
        let readable = archive
            .entries
            .iter()
            .filter(|entry| !entry.is_directory)
            .all(|entry| archive.stream(entry, u64::MAX, |_| ()).is_ok());
        if readable {
            "ok"
        } else {
            "E_CONTAINER_ZIP"
        }
    });
    assert!(count >= 90, "{count}");
}
