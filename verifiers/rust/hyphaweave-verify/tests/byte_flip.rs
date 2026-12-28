// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Byte-flip gate: in every case of `vectors-v2/` whose verdict is `valid` or
//! `erased`, every octet of the target is changed in turn, and the verdict must
//! not be `valid` or `erased` again. The octets of a zip that no rule constrains
//! are the only exceptions ([`free_octets`]); their number is printed.
//!
//! It takes minutes, so it is ignored by default:
//! `cargo test --release --test byte_flip -- --include-ignored --nocapture`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use hyphaweave_verify::options::ContainerInput;
use hyphaweave_verify::{json, v2};

type Files = BTreeMap<String, Vec<u8>>;

enum Target {
    Record(Vec<u8>),
    Zip(Vec<u8>),
    Files(Files),
}

struct Case {
    id: String,
    options: v2::Options,
    target: Target,
}

fn children(directory: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(directory)
        .expect("directory")
        .map(|entry| entry.expect("entry").path())
        .collect();
    paths.sort();
    paths
}

fn collect(root: &Path, directory: &Path, files: &mut Files) {
    for path in children(directory) {
        if path.is_dir() {
            collect(root, &path, files);
        } else {
            let name = path.strip_prefix(root).expect("below the root");
            let name = name.to_str().expect("UTF-8").to_owned();
            files.insert(name, fs::read(&path).expect("file"));
        }
    }
}

fn positive_cases() -> Vec<Case> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../vectors-v2");
    let mut cases = Vec::new();
    for category in children(&root).iter().filter(|path| path.is_dir()) {
        for directory in children(category) {
            let Ok(description) = fs::read(directory.join("case.json")) else {
                continue;
            };
            let case = json::parse_object(&description).expect("case.json");
            if !matches!(case.get_str("verdict"), Some("valid" | "erased")) {
                continue;
            }
            let context = case.get_str("context").map(|name| {
                let mut files = Files::new();
                let root = directory.join(name);
                collect(&root, &root, &mut files);
                files.retain(|name, _| !name.contains('/') && name.ends_with(".json"));
                files.into_values().collect::<Vec<_>>()
            });
            let policy = directory.join(case.get_str("policy").expect("policy"));
            let policy = fs::read(policy).expect("policy file");
            let input = directory.join(case.get_str("input").expect("input"));
            let target = if case.get_str("target") == Some("record") {
                Target::Record(fs::read(&input).expect("record"))
            } else if input.is_dir() {
                let mut files = Files::new();
                collect(&input, &input, &mut files);
                Target::Files(files)
            } else {
                Target::Zip(fs::read(&input).expect("zip"))
            };
            cases.push(Case {
                id: case.get_str("id").expect("id").to_owned(),
                options: v2::Options::new(&policy, context.as_deref()).expect("options"),
                target,
            });
        }
    }
    cases
}

fn container_passes(input: &ContainerInput, options: &v2::Options) -> bool {
    let report = v2::verify_container(input, options).expect("no I/O");
    report.verdict().is_success()
}

/// The octets of a zip that no rule constrains: version needed, time and date of a
/// local header; made by, version, time, date, internal and external attributes of a
/// central entry (v1 §11.9); the identifier and content of an unknown extra field
/// (rule Z4); the version fields of the ZIP64 end record (Z5). Lengths are never free.
/// The end record is in the last 22 octets of every vector.
fn free_octets(zip: &[u8]) -> BTreeSet<usize> {
    let short = |at: usize| usize::from(zip[at]) | usize::from(zip[at + 1]) << 8;
    let long = |at: usize| short(at) | short(at + 2) << 16;
    let mut free = BTreeSet::new();
    let Some(end) = zip.len().checked_sub(22) else {
        return free;
    };
    if !zip[end..].starts_with(b"PK\x05\x06") {
        return free;
    }
    // Frees the unknown fields and returns where the content of the ZIP64 field is.
    let extra = |free: &mut BTreeSet<usize>, mut at: usize, size: usize| {
        let (stop, mut zip64) = (at + size, None);
        while at < stop {
            let next = at + 4 + short(at + 2);
            if short(at) == 1 {
                zip64 = Some(at + 4);
            } else {
                free.extend([at, at + 1]);
                free.extend(at + 4..next);
            }
            at = next;
        }
        zip64
    };
    let mut entry = long(end + 16);
    if zip[end - 20..].starts_with(b"PK\x06\x07") {
        let record = long(end - 12);
        free.extend(record + 12..record + 16);
        entry = long(record + 48);
    }
    while zip[entry..].starts_with(b"PK\x01\x02") {
        free.extend((4..=6).chain(12..=15).chain(36..=41).map(|at| entry + at));
        let start = entry + 46 + short(entry + 28);
        let zip64 = extra(&mut free, start, short(entry + 30));
        let mut local = long(entry + 42);
        if local == 0xffff_ffff {
            let sizes = [20, 24].map(|at| usize::from(long(entry + at) == 0xffff_ffff));
            local = long(zip64.expect("ZIP64 field") + 8 * (sizes[0] + sizes[1]));
        }
        assert!(zip[local..].starts_with(b"PK\x03\x04"));
        free.extend([4, 5, 10, 11, 12, 13].map(|at| local + at));
        extra(&mut free, local + 30 + short(local + 26), short(local + 28));
        entry = start + short(entry + 30) + short(entry + 32);
    }
    free
}

/// `(octets changed, free octets, octets whose change is not noticed)`.
fn flip(case: &Case) -> (usize, usize, Vec<String>) {
    let (mut octets, mut free, mut found) = (0, 0, Vec::new());
    match &case.target {
        Target::Record(bytes) => {
            let passes = |bytes: &[u8]| {
                v2::verify_record(bytes, &case.options)
                    .verdict()
                    .is_success()
            };
            assert!(passes(bytes), "{}", case.id);
            let mut bytes = bytes.clone();
            for at in 0..bytes.len() {
                bytes[at] ^= 1;
                octets += 1;
                if passes(&bytes) {
                    found.push(format!("{} octet {at}", case.id));
                }
                bytes[at] ^= 1;
            }
        }
        Target::Zip(bytes) => {
            let mut input = ContainerInput::Zip(bytes.clone());
            assert!(container_passes(&input, &case.options), "{}", case.id);
            let ignored = free_octets(bytes);
            for at in 0..bytes.len() {
                if ignored.contains(&at) {
                    free += 1;
                    continue;
                }
                let ContainerInput::Zip(changed) = &mut input else {
                    unreachable!()
                };
                changed[at] ^= 1;
                octets += 1;
                if container_passes(&input, &case.options) {
                    found.push(format!("{} octet {at}", case.id));
                }
                let ContainerInput::Zip(changed) = &mut input else {
                    unreachable!()
                };
                changed[at] ^= 1;
            }
        }
        Target::Files(files) => {
            let mut input = ContainerInput::Files(files.clone());
            assert!(container_passes(&input, &case.options), "{}", case.id);
            for (name, bytes) in files {
                for at in 0..bytes.len() {
                    let change = |input: &mut ContainerInput| {
                        if let ContainerInput::Files(files) = input {
                            files.get_mut(name).expect("file")[at] ^= 1;
                        }
                    };
                    change(&mut input);
                    octets += 1;
                    if container_passes(&input, &case.options) {
                        found.push(format!("{} {name} octet {at}", case.id));
                    }
                    change(&mut input);
                }
            }
        }
    }
    (octets, free, found)
}

#[test]
#[ignore = "takes minutes; the CI job rust-gates runs it"]
fn every_changed_octet_is_noticed() {
    let cases = positive_cases();
    assert!(cases.len() >= 160, "{} cases", cases.len());
    let next = AtomicUsize::new(0);
    let results = Mutex::new((0, 0, Vec::new()));
    let threads = std::thread::available_parallelism().map_or(1, |count| count.get().min(6));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some(case) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let (octets, free, found) = flip(case);
                    let mut results = results.lock().expect("lock");
                    results.0 += octets;
                    results.1 += free;
                    results.2.extend(found);
                }
            });
        }
    });
    let (octets, free, found) = results.into_inner().expect("lock");
    println!(
        "{} cases, {octets} octets changed, {free} free octets of zips, {} not noticed",
        cases.len(),
        found.len()
    );
    assert!(
        found.is_empty(),
        "{}",
        found[..found.len().min(60)].join("\n")
    );
}
