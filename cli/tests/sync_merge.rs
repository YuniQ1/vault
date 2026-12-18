mod common;

use common::sync_harness::SyncHarness;
use common::{bin, init_offline};
use predicates::prelude::*;
use tempfile::TempDir;

fn pair() -> (SyncHarness, TempDir, TempDir) {
    let server = SyncHarness::start();
    let a = TempDir::new().unwrap();
    let b = TempDir::new().unwrap();
    init_offline(&a);
    std::fs::copy(a.path().join("vault.bin"), b.path().join("vault.bin")).unwrap();
    server.attach(&a, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    server.attach(&b, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    (server, a, b)
}

fn set(home: &TempDir, field: &str, value: &str) {
    bin(home)
        .args(["set", "aliyun-aksk", field, "--value-stdin"])
        .write_stdin(format!("{value}\n"))
        .assert()
        .success();
}

fn assert_values(home: &TempDir, ak: &str, sk: &str) {
    bin(home)
        .args([
            "exec",
            "aliyun-aksk",
            "--",
            "sh",
            "-c",
            &format!("test \"$AK\" = {ak} && test \"$SK\" = {sk}"),
        ])
        .assert()
        .success();
}

#[test]
fn existing_item_updates_and_different_fields_merge_bidirectionally() {
    let (server, a, b) = pair();
    set(&a, "ak", "base-ak");
    set(&a, "sk", "base-sk");
    server.sync(&a);
    server.sync(&b);
    assert_values(&b, "base-ak", "base-sk");

    set(&a, "ak", "a-ak");
    set(&b, "sk", "b-sk");
    server.sync(&a);
    server.sync(&b);
    server.sync(&a);

    assert_values(&a, "a-ak", "b-sk");
    assert_values(&b, "a-ak", "b-sk");
    assert!(server.backfill_count() > 0);
    let index = server.backfill_json();
    assert!(index.contains("aliyun-aksk") && index.contains("ak") && index.contains("sk"));
    assert!(!index.contains("a-ak") && !index.contains("b-sk"));
}

#[test]
fn same_field_conflict_preserves_local_and_remote_without_copy() {
    let (server, a, b) = pair();
    set(&a, "ak", "base-ak");
    set(&a, "sk", "base-sk");
    server.sync(&a);
    server.sync(&b);

    set(&a, "ak", "a-ak");
    set(&b, "ak", "b-ak");
    server.sync(&a);
    server.clear_backfill();
    bin(&b)
        .arg("sync")
        .assert()
        .code(5)
        .stdout(predicate::str::contains("conflicts=1"));
    assert_eq!(server.backfill_count(), 0);
    assert_values(&a, "a-ak", "base-sk");
    assert_values(&b, "b-ak", "base-sk");
    bin(&b)
        .arg("ls")
        .assert()
        .success()
        .stdout(predicate::str::contains("冲突副本").not());

    // 未裁决前重试不得把 B 的值覆盖到云端。
    server.sync(&b);
    server.sync(&a);
    assert_values(&a, "a-ak", "base-sk");
    assert_values(&b, "b-ak", "base-sk");

    let conflicts = bin(&b).arg("conflicts").output().unwrap();
    assert!(conflicts.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&conflicts.stdout),
        String::from_utf8_lossy(&conflicts.stderr)
    );
    assert!(text.contains("aliyun-aksk"));
    assert!(!text.contains("a-ak") && !text.contains("b-ak"));
    bin(&b)
        .args(["resolve", "aliyun-aksk", "ak", "--keep", "remote"])
        .assert()
        .success();
    server.sync(&b);
    server.sync(&a);
    assert_values(&a, "a-ak", "base-sk");
    assert_values(&b, "a-ak", "base-sk");
}
