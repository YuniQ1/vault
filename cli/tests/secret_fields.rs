mod common;

use common::{assert_output_has_no_secrets, bin, init_offline};
use predicates::prelude::*;
use tempfile::TempDir;

fn set_value(home: &TempDir, field: &str, env: &str, value: &str) {
    let output = bin(home)
        .args(["set", "aliyun-aksk", field, "--env", env, "--value-stdin"])
        .write_stdin(format!("{value}\n"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_output_has_no_secrets(&output, &[value]);
}

#[test]
fn ai_set_upserts_fields_and_exec_injects_the_whole_group() {
    let home = TempDir::new().unwrap();
    init_offline(&home);
    set_value(&home, "ak", "ALIBABA_CLOUD_ACCESS_KEY_ID", "test-ak-value");
    set_value(
        &home,
        "sk",
        "ALIBABA_CLOUD_ACCESS_KEY_SECRET",
        "test-sk-value",
    );

    let show = bin(&home).args(["show", "aliyun-aksk"]).output().unwrap();
    assert!(show.status.success());
    let text = String::from_utf8_lossy(&show.stdout);
    assert!(text.contains("ak") && text.contains("sk"));
    assert!(text.contains("ALIBABA_CLOUD_ACCESS_KEY_ID"));
    assert_output_has_no_secrets(&show, &["test-ak-value", "test-sk-value"]);

    let exec = bin(&home)
        .args([
            "exec", "aliyun-aksk", "--", "sh", "-c",
            "test \"$ALIBABA_CLOUD_ACCESS_KEY_ID\" = test-ak-value && test \"$ALIBABA_CLOUD_ACCESS_KEY_SECRET\" = test-sk-value && test \"$LKV_ITEM\" = aliyun-aksk",
        ])
        .output()
        .unwrap();
    assert!(
        exec.status.success(),
        "{}",
        String::from_utf8_lossy(&exec.stderr)
    );
    assert_output_has_no_secrets(&exec, &["test-ak-value", "test-sk-value"]);

    // 覆盖 ak 不得清空 sk。
    set_value(
        &home,
        "ak",
        "ALIBABA_CLOUD_ACCESS_KEY_ID",
        "test-ak-value-2",
    );
    bin(&home)
        .args(["exec", "aliyun-aksk", "--", "sh", "-c", "test \"$ALIBABA_CLOUD_ACCESS_KEY_ID\" = test-ak-value-2 && test \"$ALIBABA_CLOUD_ACCESS_KEY_SECRET\" = test-sk-value"])
        .assert()
        .success();
}

#[test]
fn generate_writes_without_printing_and_reserved_env_is_rejected() {
    let home = TempDir::new().unwrap();
    init_offline(&home);
    let output = bin(&home)
        .args(["set", "generated", "token", "--generate", "--length", "32"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("未回显"));
    bin(&home)
        .args([
            "exec",
            "generated",
            "--",
            "sh",
            "-c",
            "test ${#TOKEN} -eq 32",
        ])
        .assert()
        .success();
    bin(&home)
        .args([
            "set",
            "generated",
            "bad",
            "--env",
            "LKV_PASSWORD",
            "--value-stdin",
        ])
        .write_stdin("not-accepted\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("保留").or(predicate::str::contains("env")));
    bin(&home)
        .args([
            "--password-stdin",
            "set",
            "generated",
            "bad2",
            "--value-stdin",
        ])
        .write_stdin("value\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("不能同时使用"));
}

#[test]
fn explicit_agent_scope_still_blocks_set_and_exec() {
    let home = TempDir::new().unwrap();
    init_offline(&home);
    set_value(&home, "ak", "AK", "scoped-value");
    bin(&home)
        .args(["agent-scope", "aliyun-aksk", "needs_approval"])
        .assert()
        .success();
    bin(&home)
        .args(["set", "aliyun-aksk", "sk", "--value-stdin"])
        .write_stdin("blocked-value\n")
        .assert()
        .code(4)
        .stderr(predicate::str::contains("需人工确认"));
    bin(&home)
        .args(["agent-scope", "aliyun-aksk", "prohibited"])
        .assert()
        .success();
    bin(&home)
        .args(["exec", "aliyun-aksk", "--", "true"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("禁止 AI"));
}

#[test]
fn field_copy_and_reveal_remain_human_only() {
    let home = TempDir::new().unwrap();
    init_offline(&home);
    set_value(&home, "ak", "AK", "human-only-value");
    for command in ["copy", "reveal"] {
        let output = bin(&home)
            .args([command, "aliyun-aksk", "ak"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert_output_has_no_secrets(&output, &["human-only-value"]);
        assert!(String::from_utf8_lossy(&output.stderr).contains("仅限人工终端"));
    }
}

#[test]
fn encrypted_export_import_preserves_fields_and_env_bindings() {
    let source = TempDir::new().unwrap();
    init_offline(&source);
    set_value(&source, "ak", "ALIYUN_AK", "export-ak");
    set_value(&source, "sk", "ALIYUN_SK", "export-sk");
    let export = source.path().join("vault-export.bin");
    bin(&source)
        .args(["export", export.to_str().unwrap()])
        .env("LKV_EXPORT_PASSWORD", "test-export-password")
        .assert()
        .success();

    let restored = TempDir::new().unwrap();
    init_offline(&restored);
    bin(&restored)
        .args(["import", export.to_str().unwrap()])
        .env("LKV_EXPORT_PASSWORD", "test-export-password")
        .assert()
        .success();
    bin(&restored)
        .args([
            "exec",
            "aliyun-aksk",
            "--",
            "sh",
            "-c",
            "test \"$ALIYUN_AK\" = export-ak && test \"$ALIYUN_SK\" = export-sk",
        ])
        .assert()
        .success();
}

#[test]
fn legacy_username_password_and_add_default_remain_compatible() {
    let home = TempDir::new().unwrap();
    init_offline(&home);
    bin(&home)
        .args(["add", "legacy", "--username", "alice", "--value-stdin"])
        .write_stdin("legacy-password\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("AI 权限=allowed"));
    bin(&home)
        .args([
            "exec",
            "legacy",
            "--",
            "sh",
            "-c",
            "test \"$LKV_USERNAME\" = alice && test \"$LKV_PASSWORD\" = legacy-password",
        ])
        .assert()
        .success();
}
