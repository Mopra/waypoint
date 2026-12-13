//! storage::sanitise_path never panics, and a path it accepts is safe on
//! every OS: relative, no root or prefix, no `.` or `..`, no separator, NUL,
//! drive colon or other Windows forbidden character inside a component, no
//! trailing dot or space, no Windows device name, and bounded lengths.
//!
//! Input layout: components separated by byte 0x1f, each read as lossy UTF-8.
#![no_main]

use std::path::Component;

use libfuzzer_sys::fuzz_target;
use waypoint_core::storage::{self, MAX_COMPONENT_BYTES, MAX_PATH_COMPONENTS};

fn is_device_name(c: &str) -> bool {
    let stem = c
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let prefix = stem.get(..3).unwrap_or("");
    let rest = stem.get(3..).unwrap_or("");
    (prefix == "COM" || prefix == "LPT")
        && matches!(
            rest,
            "0" | "1"
                | "2"
                | "3"
                | "4"
                | "5"
                | "6"
                | "7"
                | "8"
                | "9"
                | "\u{b9}"
                | "\u{b2}"
                | "\u{b3}"
        )
}

fuzz_target!(|data: &[u8]| {
    let components: Vec<String> = data
        .split(|&b| b == 0x1f)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    let Ok(path) = storage::sanitise_path(&components) else {
        return;
    };
    assert!(path.is_relative(), "not relative: {path:?}");
    assert!(!path.has_root(), "has a root: {path:?}");
    let mut count = 0;
    for comp in path.components() {
        count += 1;
        let Component::Normal(os) = comp else {
            panic!("non normal component {comp:?} in {path:?}");
        };
        let c = os.to_str().expect("component is not UTF-8");
        assert!(!c.is_empty(), "empty component in {path:?}");
        assert!(c != "." && c != "..", "dot component in {path:?}");
        assert!(
            !c.contains(['/', '\\', '\0', ':', '<', '>', '"', '|', '?', '*']),
            "forbidden character in component {c:?}"
        );
        assert!(
            !c.chars().any(char::is_control),
            "control character in {c:?}"
        );
        assert!(!c.ends_with(['.', ' ']), "trailing dot or space in {c:?}");
        assert!(
            c.len() <= MAX_COMPONENT_BYTES,
            "component too long: {} bytes",
            c.len()
        );
        assert!(!is_device_name(c), "Windows device name {c:?}");
    }
    assert!(count >= 1, "empty path accepted");
    assert!(count <= MAX_PATH_COMPONENTS, "too many components: {count}");
});
