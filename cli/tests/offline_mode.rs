mod common;

use common::{MASTER, bin, init_offline};
use predicates::prelude::*;
use tempfile::TempDir;

#[test]
fn offline_init_only_needs_master_password() {
    let home = TempDir::new().unwrap();
    let output = bin(&home).args(["init", "--offline"]).output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("恢复码（只显示一次"));
    assert!(!home.path().join("recovery.bin").exists());
    bin(&home)
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("mode: offline"));
}

#[test]
fn non_interactive_default_is_offline_and_recovery_is_opt_in() {
    let home = TempDir::new().unwrap();
    let output = bin(&home).arg("init").output().unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("恢复码（只显示一次"));

    let legacy = TempDir::new().unwrap();
    bin(&legacy)
        .args(["init", "--offline", "--with-recovery"])
        .assert()
        .success()
        .stdout(predicate::str::contains("恢复码"));
    assert!(legacy.path().join("recovery.bin").exists());
}

#[test]
fn offline_sync_daemon_and_exec_do_not_require_cloud() {
    let home = TempDir::new().unwrap();
    init_offline(&home);
    bin(&home)
        .args(["add", "offline-item", "--value-stdin"])
        .write_stdin("offline-test-secret\n")
        .assert()
        .success();
    bin(&home)
        .args([
            "exec",
            "offline-item",
            "--",
            "sh",
            "-c",
            "test -n \"$LKV_PASSWORD\"",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("云").not());
    bin(&home)
        .arg("sync")
        .assert()
        .success()
        .stdout(predicate::str::contains("仅保存在本机"));
    bin(&home)
        .args(["daemon", "--interval", "5", "--update-check-interval", "0"])
        .assert()
        .success()
        .stdout(predicate::str::contains("离线"));
    let audit = std::fs::read_to_string(home.path().join("audit.jsonl")).unwrap();
    assert!(!audit.contains("offline-test-secret"));
}

#[test]
fn legacy_remote_config_infers_online_mode() {
    let home = TempDir::new().unwrap();
    init_offline(&home);
    std::fs::write(
        home.path().join("remote.json"),
        format!(r#"{{"server":"http://127.0.0.1:1","account_id":"a","device_id":"d","cursor":0,"pushed":{{}},"pending_deletes":[]}}"#),
    )
    .unwrap();
    bin(&home)
        .arg("doctor")
        .env("LKV_MASTER_PASSWORD", MASTER)
        .assert()
        .success()
        .stdout(predicate::str::contains("mode: online"));
}
