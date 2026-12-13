//! End-to-end tests of `indra detect` against throwaway rule folders.

use std::fs;
use std::process::Command;

const BASE: &str = "title: Failed SSH login\nid: 0b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d\nname: ssh_failed_login\nstatus: experimental\ndescription: A failed password\ndate: 2026-12-01\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  sel:\n    message|contains: Failed password\n  condition: sel\nlevel: low\n";
const CORR: &str = "title: SSH brute force\nid: 1b3a4d1e-2c5f-4a6b-9c8d-7e6f5a4b3c2d\nname: ssh_bruteforce\nstatus: experimental\ndescription: Five failures\ndate: 2026-12-01\nlevel: high\ncorrelation:\n  type: event_count\n  rules:\n    - ssh_failed_login\n  group-by:\n    - src_ip\n  timespan: 5m\n  condition:\n    gte: 5\n";

fn events_run(format: &str) -> (String, bool) {
    let dir = std::env::temp_dir().join(format!(
        "indra-detect-test-{}-{}",
        std::process::id(),
        format
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("base.yml"), BASE).unwrap();
    fs::write(dir.join("brute.yml"), CORR).unwrap();
    let ev: String = (0..5)
        .map(|i| format!("{{\"@timestamp\":\"2026-12-01T10:0{}:00Z\",\"message\":\"Failed password for root\",\"src_ip\":\"10.0.0.1\"}}\n", i))
        .collect();
    fs::write(dir.join("ev.jsonl"), ev).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_indra"))
        .current_dir(&dir)
        .args([
            "detect", "test", ".", "--events", "ev.jsonl", "--format", format,
        ])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&dir);
    (String::from_utf8(o.stdout).unwrap(), o.status.success())
}

#[test]
fn github_output_has_the_correlation_rules() {
    let (out, ok) = events_run("github");
    assert!(ok, "{}", out);
    let line = out
        .lines()
        .find(|l| l.contains("SSH brute force"))
        .unwrap_or_else(|| panic!("no correlation notice in:\n{}", out));
    assert!(line.starts_with("::notice "), "{}", line);
    assert!(line.contains("fired 1 time(s)"), "{}", line);
    assert!(line.contains("src_ip=10.0.0.1"), "{}", line);
}

#[test]
fn junit_output_has_a_testcase_per_correlation_rule() {
    let (out, ok) = events_run("junit");
    assert!(ok, "{}", out);
    assert!(out.contains("name=\"correlation\""), "{}", out);
    assert!(out.contains("fired 1 time(s)"), "{}", out);
    assert!(out.contains("tests=\"2\""), "{}", out);
}
