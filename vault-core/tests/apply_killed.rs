// SPDX-License-Identifier: Apache-2.0
// Copyright the UnENVerse contributors.
//! R27: a node killed in the middle of writing a secret file leaves the old file or the new one,
//! never part of either. The writer is this test binary run again as a child, then SIGKILLed.
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vault_core::nodes_apply::{apply, sha256_hex};

const DIR: &str = "UNV_TEST_APPLY_DIR";
/// Large enough that a write takes long enough to be cut in two.
const SIZE: usize = 8 << 20;

fn payloads() -> [Vec<u8>; 2] {
    [vec![b'a'; SIZE], vec![b'b'; SIZE]]
}

/// The child: applies the two payloads in turn until it is killed. Without the variable (a normal
/// test run) it does nothing.
#[test]
fn writer() {
    let Ok(dir) = std::env::var(DIR) else { return };
    let dir = Path::new(&dir);
    let target = serde_json::from_value(serde_json::json!({
        "id": "secret", "path": dir.join("secret"), "project": "p", "exporter": "env",
        "mode": "push", "apply": true, "validate": null, "reload": null
    }))
    .unwrap();
    let all = payloads().map(|p| (sha256_hex(&p), p));
    // Bounded, so a parent that fails before the kill leaves no writer behind for good.
    let started = Instant::now();
    for (sha, content) in all.iter().cycle() {
        if started.elapsed() > Duration::from_secs(90) {
            break;
        }
        apply(&target, content, sha, &dir.join("state")).unwrap();
        std::fs::write(dir.join("applied"), []).unwrap();
    }
}

/// The temporary file a write in progress leaves beside the target.
fn half_written(dir: &Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|f| f.path())
        .filter(|p| p.extension().is_some_and(|x| x == "tmp"))
        .collect()
}

#[test]
fn a_writer_killed_at_any_point_leaves_one_whole_payload() {
    let dir = std::env::temp_dir().join(format!("unv-killed-{}", vault_core::new_uuid()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("secret");
    let [a, b] = payloads();
    let mut cut = 0;
    for round in 0..24_u64 {
        let _ = std::fs::remove_file(dir.join("applied"));
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "writer", "--test-threads=1"])
            .env(DIR, &dir)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        // Waits for one whole apply, then for the next write to be under way: a temporary file
        // beside the target, or a target that is not whole.
        let mut first_done = false;
        loop {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "the writer never got to a second write"
            );
            assert!(child.try_wait().unwrap().is_none(), "the writer stopped");
            first_done = first_done || dir.join("applied").exists();
            if first_done
                && (!half_written(&dir).is_empty()
                    || std::fs::metadata(&target).is_ok_and(|m| m.len() != SIZE as u64))
            {
                break;
            }
        }
        // A different point in the write each round.
        std::thread::sleep(Duration::from_micros(round * 300));
        child.kill().unwrap();
        child.wait().unwrap();
        let found = std::fs::read(&target).unwrap();
        assert!(
            found == a || found == b,
            "round {round}: {} bytes, neither payload",
            found.len()
        );
        for left in half_written(&dir) {
            cut += 1;
            std::fs::remove_file(left).unwrap();
        }
    }
    assert!(cut > 0, "no kill landed inside a write");
    let _ = std::fs::remove_dir_all(&dir);
}
