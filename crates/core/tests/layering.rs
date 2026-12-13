//! Light Onion layering check (PLAN 3.1).
//!
//! Reads the source of every pure file and fails if its non-test part uses IO,
//! clocks, OS randomness or an outer module. Also checks that the bencode crate
//! has no dependencies.

use std::fs;
use std::path::{Path, PathBuf};

/// Pure files, relative to the workspace `crates` directory.
const PURE_FILES: &[&str] = &[
    "bencode/src/lib.rs",
    "core/src/id.rs",
    "core/src/limits.rs",
    "core/src/metainfo.rs",
    "core/src/magnet.rs",
    "core/src/pieces.rs",
    "core/src/tracker/mod.rs",
    "core/src/peer/mod.rs",
    "core/src/peer/ext.rs",
    "core/src/peer/mse.rs",
    "core/src/peer/choke.rs",
    "core/src/storage/mod.rs",
    "core/src/dht/mod.rs",
    "core/src/net/rate.rs",
    "core/src/utp/mod.rs",
    "core/src/app/model.rs",
];

/// Tokens a pure file must never contain outside its tests.
const FORBIDDEN: &[&str] = &[
    "tokio",
    "std::fs",
    "TcpStream",
    "UdpSocket",
    "TcpListener",
    "Instant::now",
    "SystemTime::now",
    "getrandom",
    "crate::engine",
    "crate::net::dial",
    "crate::net::http",
    "crate::app::commands",
    "crate::app::queries",
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("core crate sits inside crates/")
        .to_path_buf()
}

/// The part of a source file before its first `#[cfg(test)]`, with `//`
/// comments removed so prose about what a module avoids does not trip the check.
fn non_test_code(source: &str) -> String {
    let code = match source.find("#[cfg(test)]") {
        Some(i) => &source[..i],
        None => source,
    };
    code.lines()
        .map(|line| match line.find("//") {
            Some(i) => &line[..i],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every (line number, token) pair found in the non-test code.
fn violations(source: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for (n, line) in non_test_code(source).lines().enumerate() {
        for token in FORBIDDEN {
            if line.contains(token) {
                found.push((n + 1, *token));
            }
        }
    }
    found
}

#[test]
fn pure_files_stay_pure() {
    let root = crates_dir();
    let mut failures = Vec::new();
    for rel in PURE_FILES {
        let path = root.join(rel);
        let source = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                failures.push(format!("crates/{rel}: cannot read ({e})"));
                continue;
            }
        };
        for (line, token) in violations(&source) {
            failures.push(format!(
                "crates/{rel}:{line}: pure file uses forbidden token `{token}`"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "layering violations:\n{}",
        failures.join("\n")
    );
}

/// Where a Cargo.toml section header puts us.
enum Section {
    /// `[dependencies]`, `[build-dependencies]` or a target specific form: every key is a dependency.
    DependencyList,
    /// `[dependencies.foo]` and similar: the header itself is a dependency.
    DependencyTable,
    /// Anything else, including `[dev-dependencies]`.
    Other,
}

fn classify(header: &str) -> Section {
    let name = header.trim_matches(|c| c == '[' || c == ']').trim();
    let segments: Vec<&str> = name.split('.').collect();
    let is_dep = |s: &&str| matches!(*s, "dependencies" | "build-dependencies");
    match segments.split_last() {
        Some((last, _)) if is_dep(last) => Section::DependencyList,
        Some((_, rest)) if rest.iter().any(is_dep) => Section::DependencyTable,
        _ => Section::Other,
    }
}

/// Dependencies declared in a manifest, one string each.
fn dependency_entries(manifest: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut in_list = false;
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_list = false;
            match classify(line) {
                Section::DependencyList => in_list = true,
                Section::DependencyTable => found.push(line.to_string()),
                Section::Other => {}
            }
        } else if in_list {
            found.push(line.to_string());
        }
    }
    found
}

#[test]
fn bencode_has_no_dependencies() {
    let path = crates_dir().join("bencode/Cargo.toml");
    let manifest = fs::read_to_string(&path).expect("read crates/bencode/Cargo.toml");
    assert!(
        manifest.lines().any(|l| l.trim() == "[dependencies]"),
        "crates/bencode/Cargo.toml: expected an empty [dependencies] section"
    );
    let entries = dependency_entries(&manifest);
    assert!(
        entries.is_empty(),
        "crates/bencode/Cargo.toml must have no dependencies, found:\n{}",
        entries.join("\n")
    );
}

#[test]
fn checker_catches_and_ignores_the_right_things() {
    let src = "use std::fs;\n// no tokio here\nfn f() {}\n#[cfg(test)]\nmod tests { use tokio; }\n";
    assert_eq!(violations(src), vec![(1, "std::fs")]);
    assert!(violations("use crate::net::rate;\n").is_empty());
    assert_eq!(
        violations("let t = std::time::Instant::now();"),
        vec![(1, "Instant::now")]
    );

    assert!(
        dependency_entries(
            "[package]\nname = \"x\"\n\n[dependencies]\n\n[lints]\nworkspace = true\n"
        )
        .is_empty()
    );
    assert_eq!(dependency_entries("[dependencies]\nfoo = \"1\"\n").len(), 1);
    assert_eq!(
        dependency_entries("[dependencies.foo]\nversion = \"1\"\n").len(),
        1
    );
    assert_eq!(
        dependency_entries("[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n").len(),
        1
    );
    assert!(dependency_entries("[dev-dependencies]\nfoo = \"1\"\n").is_empty());
}
