mod common;

use common::sync_harness::SyncHarness;
use common::{MASTER, bin, init_offline};
use linkee_vault_cli::{remote, store};
use predicates::prelude::*;
use tempfile::TempDir;

fn set(home: &TempDir, item: &str, field: &str, value: &str) {
    bin(home)
        .args(["set", item, field, "--value-stdin"])
        .write_stdin(format!("{value}\n"))
        .assert()
        .success();
}

#[test]
fn connect_empty_cloud_uploads_offline_vault_and_disconnect_keeps_local() {
    let server = SyncHarness::start();
    let home = TempDir::new().unwrap();
    init_offline(&home);
    set(&home, "offline-item", "token", "offline-value");
    bin(&home)
        .args(["connect", "--server", server.url(), "--account", "account"])
        .assert()
        .success()
        .stdout(predicate::str::contains("existing_merge=false"));
    bin(&home)
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("mode: online"));
    bin(&home)
        .args([
            "exec",
            "offline-item",
            "--",
            "sh",
            "-c",
            "test \"$TOKEN\" = offline-value",
        ])
        .assert()
        .success();
    assert!(!home.path().join("recovery.bin").exists());
    assert!(std::fs::read_dir(home.path()).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("connect-backup-")
    }));

    bin(&home)
        .args(["disconnect", "--keep-local"])
        .assert()
        .success();
    bin(&home)
        .arg("sync")
        .assert()
        .success()
        .stdout(predicate::str::contains("仅保存在本机"));
    bin(&home)
        .args([
            "exec",
            "offline-item",
            "--",
            "sh",
            "-c",
            "test \"$TOKEN\" = offline-value",
        ])
        .assert()
        .success();
}

#[test]
fn self_join_needs_only_wechat_account_and_master_password() {
    let server = SyncHarness::start();
    let cloud = TempDir::new().unwrap();
    init_offline(&cloud);
    set(&cloud, "cloud-item", "token", "cloud-value");
    bin(&cloud)
        .args(["connect", "--server", server.url(), "--account", "account"])
        .assert()
        .success();

    let local = TempDir::new().unwrap();
    init_offline(&local);
    set(&local, "offline-item", "token", "offline-value");
    bin(&local)
        .args(["connect", "--server", server.url(), "--account", "account"])
        .assert()
        .success()
        .stdout(predicate::str::contains("existing_merge=true"));
    assert!(!local.path().join("recovery.bin").exists());
    bin(&local)
        .args([
            "exec",
            "cloud-item",
            "--",
            "sh",
            "-c",
            "test \"$TOKEN\" = cloud-value",
        ])
        .assert()
        .success();
    bin(&local)
        .args([
            "exec",
            "offline-item",
            "--",
            "sh",
            "-c",
            "test \"$TOKEN\" = offline-value",
        ])
        .assert()
        .success();
}

#[test]
fn self_join_rejects_wrong_master_password_without_activation() {
    let server = SyncHarness::start();
    let cloud = TempDir::new().unwrap();
    init_offline(&cloud);
    set(&cloud, "cloud-item", "token", "cloud-value");
    bin(&cloud)
        .args(["connect", "--server", server.url(), "--account", "account"])
        .assert()
        .success();

    let local = TempDir::new().unwrap();
    bin(&local)
        .env("LKV_MASTER_PASSWORD", "wrong-master-password")
        .args(["init", "--offline"])
        .assert()
        .success();
    let before = std::fs::read(local.path().join("vault.bin")).unwrap();
    bin(&local)
        .env("LKV_MASTER_PASSWORD", "wrong-master-password")
        .args(["connect", "--server", server.url(), "--account", "account"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("主密码错误"));
    assert!(!server.completed_count());
    assert_eq!(
        std::fs::read(local.path().join("vault.bin")).unwrap(),
        before
    );
    assert!(!local.path().join("remote.json").exists());
}

#[test]
fn failed_connect_restores_vault_recovery_and_device_artifacts() {
    let server = SyncHarness::start();
    server.existing_account();
    let home = TempDir::new().unwrap();
    init_offline(&home);
    set(&home, "offline-item", "token", "offline-value");
    let path = home.path().join("vault.bin");
    let before = std::fs::read(&path).unwrap();
    unsafe { std::env::set_var("LKV_HOME", home.path()) };
    let result =
        remote::connect::connect_with_auth(server.url(), "account", MASTER.as_bytes(), None);
    assert!(result.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!home.path().join("recovery.bin").exists());
    assert!(!home.path().join("device.key").exists());
    assert!(!home.path().join("remote.json").exists());
}

#[test]
fn existing_cloud_material_rekeys_offline_items_without_losing_either_side() {
    let server = SyncHarness::start();
    let cloud = TempDir::new().unwrap();
    let offline = TempDir::new().unwrap();
    init_offline(&cloud);
    server.attach(&cloud, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    set(&cloud, "cloud-item", "token", "cloud-value");
    server.sync(&cloud);

    init_offline(&offline);
    set(&offline, "offline-item", "token", "offline-value");
    let (cloud_file, _, _) =
        store::open_with_key(MASTER.as_bytes(), &cloud.path().join("vault.bin")).unwrap();
    let material = remote::RecoveryMaterial {
        ark: cloud_file.ark,
        meta_key: cloud_file.meta_key,
    };
    let mut config = remote::Remote {
        server: server.url().to_string(),
        account_id: "account".into(),
        device_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        cursor: 0,
        pushed: Default::default(),
        pending_deletes: vec![],
        bases: Default::default(),
        outbox: Default::default(),
        failed: Default::default(),
        hostname_reported: true,
    };
    unsafe { std::env::set_var("LKV_HOME", offline.path()) };
    remote::connect::rekey_with_material(
        &mut config,
        MASTER.as_bytes(),
        &offline.path().join("vault.bin"),
        &material,
        Some(&[7; 32]),
    )
    .unwrap();
    server.sync(&offline);

    for item in ["cloud-item", "offline-item"] {
        bin(&offline).arg("show").arg(item).assert().success();
    }
    bin(&offline)
        .args([
            "exec",
            "cloud-item",
            "--",
            "sh",
            "-c",
            "test \"$TOKEN\" = cloud-value",
        ])
        .assert()
        .success();
    bin(&offline)
        .args([
            "exec",
            "offline-item",
            "--",
            "sh",
            "-c",
            "test \"$TOKEN\" = offline-value",
        ])
        .assert()
        .success();

    // 云恢复材料也必须写入 recovery.bin，不能残留连接前的离线恢复码。
    let code = linkee_vault_core::keys::encode_recovery_code(&[7; 32]);
    store::recover(
        &code,
        b"new-master-after-connect",
        &offline.path().join("vault.bin"),
    )
    .expect("cloud recovery material must match recovery.bin");
}
