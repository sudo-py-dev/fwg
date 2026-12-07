//! The `fwg` binary end to end, with a temporary config directory.
//! Commands here never reach the kernel; `tests/netns` covers that.

// Test helpers should fail loudly, like the tests themselves.
#![allow(clippy::unwrap_used)]

use assert_cmd::Command;
use tempfile::TempDir;

fn fwg(dir: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("fwg").unwrap();
    cmd.arg("--config-dir").arg(dir.path().join("fwg"));
    cmd
}

fn stdout(cmd: &mut Command) -> String {
    String::from_utf8(cmd.assert().success().get_output().stdout.clone()).unwrap()
}

fn stderr_of_failure(cmd: &mut Command) -> String {
    String::from_utf8(cmd.assert().failure().get_output().stderr.clone()).unwrap()
}

#[test]
fn edits_rules_while_disabled_without_root() {
    let dir = tempfile::tempdir().unwrap();
    let out = stdout(fwg(&dir).args(["allow", "22/tcp", "comment", "ssh access"]));
    assert!(
        out.contains("Rule 1 added: allow 22/tcp comment \"ssh access\""),
        "{out}"
    );
    stdout(fwg(&dir).args(["deny", "from", "192.0.2.0/24"]));
    stdout(fwg(&dir).args(["default", "reject"]));

    let rules = std::fs::read_to_string(dir.path().join("fwg/rules.toml")).unwrap();
    assert!(rules.contains("comment = \"ssh access\""), "{rules}");
    assert!(rules.contains("incoming = \"reject\""), "{rules}");

    let json = stdout(fwg(&dir).arg("show"));
    assert!(
        json.contains("\"policy\": \"drop\"") && json.contains("\"tcp reset\""),
        "{json}"
    );
}

#[test]
fn reports_invalid_rules() {
    let dir = tempfile::tempdir().unwrap();
    let err = stderr_of_failure(fwg(&dir).args(["allow", "70000/tcp"]));
    assert_eq!(err, "fwg: invalid port `70000` (expected 1-65535)\n");
    let err = stderr_of_failure(fwg(&dir).args(["limit", "out", "22"]));
    assert!(
        err.contains("limit is only supported for incoming rules"),
        "{err}"
    );
    let err = stderr_of_failure(fwg(&dir).args(["delete", "1"]));
    assert!(err.contains("no rule number 1"), "{err}");
}

#[test]
fn reset_needs_confirmation_or_force() {
    let dir = tempfile::tempdir().unwrap();
    stdout(fwg(&dir).args(["allow", "22"]));
    let err = stderr_of_failure(fwg(&dir).arg("reset"));
    assert!(err.contains("pass --force"), "{err}");
    assert!(
        std::fs::read_to_string(dir.path().join("fwg/rules.toml"))
            .unwrap()
            .contains("[[rules]]")
    );
}

#[test]
fn unwritable_config_is_reported() {
    let err = stderr_of_failure(Command::cargo_bin("fwg").unwrap().args([
        "--config-dir",
        "/proc/fwg-test",
        "allow",
        "22",
    ]));
    assert!(
        err.starts_with("fwg: cannot create directory /proc/fwg-test"),
        "{err}"
    );
}

#[test]
fn help_lists_commands_and_examples() {
    let out = stdout(Command::cargo_bin("fwg").unwrap().arg("--help"));
    for word in ["enable", "allow", "limit", "default", "status", "Examples:"] {
        assert!(out.contains(word), "missing {word} in help:\n{out}");
    }
}

#[test]
fn route_rules_end_to_end_without_root() {
    let dir = tempfile::tempdir().unwrap();
    let out = stdout(fwg(&dir).args([
        "route", "allow", "in", "on", "eth0", "out", "on", "eth1", "to", "any", "port", "80",
        "proto", "tcp", "comment", "web",
    ]));
    assert!(
        out.contains("Rule 1 added: route allow in on eth0 out on eth1 80/tcp comment \"web\""),
        "{out}"
    );
    stdout(fwg(&dir).args(["route", "insert", "1", "deny", "in", "on", "eth1"]));

    let rules = std::fs::read_to_string(dir.path().join("fwg/rules.toml")).unwrap();
    assert!(rules.contains("direction = \"route\""), "{rules}");
    assert!(rules.contains("out_interface = \"eth1\""), "{rules}");

    let json = stdout(fwg(&dir).arg("show"));
    assert!(json.contains("\"forward\""), "{json}");
    assert!(json.contains("\"policy\": \"accept\""), "{json}");

    let out = stdout(fwg(&dir).args(["delete", "route", "deny", "in", "on", "eth1"]));
    assert!(
        out.contains("Rule 1 deleted: route deny in on eth1"),
        "{out}"
    );
    stdout(fwg(&dir).args(["delete", "1"]));
    let json = stdout(fwg(&dir).arg("show"));
    assert!(
        !json.contains("\"forward\""),
        "no route rules, no forward chain:\n{json}"
    );
}

#[test]
fn route_rules_report_mistakes() {
    let dir = tempfile::tempdir().unwrap();
    let err = stderr_of_failure(fwg(&dir).args(["route", "limit", "in", "on", "eth0"]));
    assert!(
        err.contains("limit is not supported for route rules"),
        "{err}"
    );
    let err = stderr_of_failure(fwg(&dir).args(["route", "allow", "in", "eth0"]));
    assert!(err.contains("`in` needs a value"), "{err}");
    let err = stderr_of_failure(fwg(&dir).args(["route", "allow"]));
    assert!(err.contains("required"), "{err}");
    // Plain rules have no second interface.
    stderr_of_failure(fwg(&dir).args(["allow", "in", "on", "eth0", "out", "on", "eth1"]));
}

#[test]
fn nat_rules_end_to_end_without_root() {
    let dir = tempfile::tempdir().unwrap();
    let out = stdout(fwg(&dir).args([
        "nat",
        "masquerade",
        "out",
        "on",
        "eth0",
        "from",
        "10.0.0.0/24",
    ]));
    assert!(
        out.contains("NAT rule 1 added: masquerade out on eth0 from 10.0.0.0/24"),
        "{out}"
    );
    let out = stdout(fwg(&dir).args([
        "nat", "forward", "8080/tcp", "to", "10.0.0.5", "port", "80", "comment", "web",
    ]));
    assert!(
        out.contains("NAT rule 2 added: forward 8080/tcp to 10.0.0.5 port 80 comment \"web\""),
        "{out}"
    );
    let out = stdout(fwg(&dir).args([
        "nat", "forward", "8080/tcp", "to", "10.0.0.5", "port", "80", "comment", "web",
    ]));
    assert!(out.contains("Skipped: NAT rule 2 is already"), "{out}");

    let rules = std::fs::read_to_string(dir.path().join("fwg/rules.toml")).unwrap();
    assert!(rules.contains("[[nat]]"), "{rules}");
    assert!(rules.contains("kind = \"forward\""), "{rules}");

    // `status` needs the kernel's view, so it is checked in the app tests.
    let json = stdout(fwg(&dir).arg("show"));
    assert!(
        json.contains("\"prerouting\"") && json.contains("\"postrouting\""),
        "{json}"
    );
    assert!(
        !json.contains("\"forward\""),
        "NAT alone makes no forward chain:\n{json}"
    );

    let out = stdout(fwg(&dir).args([
        "nat", "delete", "forward", "8080/tcp", "to", "10.0.0.5", "port", "80", "comment", "web",
    ]));
    assert!(out.contains("NAT rule 2 deleted"), "{out}");
    let out = stdout(fwg(&dir).args(["nat", "delete", "1"]));
    assert!(
        out.contains("NAT rule 1 deleted: masquerade out on eth0"),
        "{out}"
    );
    let json = stdout(fwg(&dir).arg("show"));
    assert!(!json.contains("rerouting"), "{json}");
    let rules = std::fs::read_to_string(dir.path().join("fwg/rules.toml")).unwrap();
    assert!(!rules.contains("nat"), "{rules}");
}

#[test]
fn nat_rules_report_mistakes() {
    let dir = tempfile::tempdir().unwrap();
    let err = stderr_of_failure(fwg(&dir).args(["nat", "forward", "8080", "to", "10.0.0.5"]));
    assert!(err.contains("port and protocol"), "{err}");
    let err = stderr_of_failure(fwg(&dir).args(["nat", "forward", "80/tcp", "to", "127.0.0.1"]));
    assert!(err.contains("another host"), "{err}");
    let err = stderr_of_failure(fwg(&dir).args(["nat", "masquerade", "from", "10.0.0.0/8"]));
    assert!(err.contains("which interface"), "{err}");
    let err = stderr_of_failure(fwg(&dir).args([
        "nat",
        "masquerade",
        "out",
        "on",
        "eth0",
        "from",
        "fd00::/8",
    ]));
    assert!(err.contains("IPv4 only"), "{err}");
    let err = stderr_of_failure(fwg(&dir).args(["nat", "delete", "3"]));
    assert!(err.contains("no NAT rule number 3"), "{err}");
    let err = stderr_of_failure(fwg(&dir).args(["nat", "delete", "snat", "x"]));
    assert!(
        err.contains("masquerade") && err.contains("forward"),
        "{err}"
    );
    let err =
        stderr_of_failure(fwg(&dir).args(["nat", "delete", "forward", "80/tcp", "to", "10.0.0.9"]));
    assert!(err.contains("no matching NAT rule"), "{err}");
    assert!(
        !dir.path().join("fwg/rules.toml").exists()
            || !std::fs::read_to_string(dir.path().join("fwg/rules.toml"))
                .unwrap()
                .contains("[[nat]]")
    );
}
