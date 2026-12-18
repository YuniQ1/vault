//! M1 本地闭环 e2e：init → add → ls/show → exec → 审计无明文。

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn bin(home: &TempDir) -> Command {
    let mut c = Command::cargo_bin("linkee-vault-cli").unwrap();
    c.env("LKV_HOME", home.path())
        .env("LKV_MASTER_PASSWORD", "test-master-password");
    c
}

#[test]
fn init_add_ls_show_exec_and_no_leak() {
    let home = TempDir::new().unwrap();

    bin(&home)
        .arg("init")
        .assert()
        .success()
        .stdout(predicate::str::contains("恢复码"));

    bin(&home)
        .args([
            "add",
            "demo-login",
            "--username",
            "alice",
            "--tag",
            "dev",
            "--agent-scope",
            "allowed",
            "--value-stdin",
        ])
        .write_stdin("s3cret-value\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("已保存"))
        .stdout(predicate::str::contains("s3cret-value").not());

    bin(&home)
        .arg("ls")
        .assert()
        .success()
        .stdout(predicate::str::contains("demo-login"))
        .stdout(predicate::str::contains("s3cret-value").not());

    bin(&home)
        .args(["show", "demo-login"])
        .assert()
        .success()
        .stdout(predicate::str::contains("title: demo-login"))
        .stdout(predicate::str::contains("s3cret-value").not());

    // exec：子进程能拿到值；lkv 自身输出不含值
    bin(&home)
        .args([
            "exec",
            "demo-login",
            "--",
            "sh",
            "-c",
            "test \"$LKV_USERNAME\" = alice && test -n \"$LKV_PASSWORD\"",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("s3cret-value").not());

    // 审计文件存在且不含明文值
    let audit = std::fs::read_to_string(home.path().join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"action\":\"exec\""));
    assert!(!audit.contains("s3cret-value"));

    // 错误主密码必须失败
    let mut c = Command::cargo_bin("linkee-vault-cli").unwrap();
    c.env("LKV_HOME", home.path())
        .env("LKV_MASTER_PASSWORD", "wrong-password")
        .arg("ls")
        .assert()
        .failure();
}

#[test]
fn password_stdin_overrides_cached_credentials() {
    let home = TempDir::new().unwrap();
    bin(&home).args(["init", "--offline"]).assert().success();

    // 即使环境或系统钥匙串中已有正确密码，显式传入的错误密码也必须解锁失败。
    let mut wrong = Command::cargo_bin("linkee-vault-cli").unwrap();
    wrong
        .env("LKV_HOME", home.path())
        .env("LKV_MASTER_PASSWORD", "test-master-password")
        .args(["ls", "--password-stdin"])
        .write_stdin("wrong-password\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("解锁失败"));

    // 反向验证：缓存中的错误密码也不能覆盖显式传入的正确密码。
    let mut correct = Command::cargo_bin("linkee-vault-cli").unwrap();
    correct
        .env("LKV_HOME", home.path())
        .env("LKV_MASTER_PASSWORD", "wrong-password")
        .args(["ls", "--password-stdin"])
        .write_stdin("test-master-password\n")
        .assert()
        .success();
}

#[test]
fn exec_missing_item_fails() {
    let home = TempDir::new().unwrap();
    bin(&home).arg("init").assert().success();
    bin(&home)
        .args(["exec", "no-such-item", "--", "true"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("不存在"));
}

#[test]
fn recovery_code_resets_master_password() {
    let home = TempDir::new().unwrap();
    let out = bin(&home)
        .args(["init", "--offline", "--with-recovery"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    let idx = lines.iter().position(|l| l.contains("恢复码")).unwrap();
    let code = lines[idx + 1].trim().to_string();
    assert_eq!(code.len(), 56);

    // 用恢复码重设主密码（新密码经 env；恢复码经 stdin，不进 argv）
    bin(&home)
        .args(["recover", "--recovery-stdin"])
        .env("LKV_MASTER_PASSWORD", "new-master-password")
        .write_stdin(format!("{code}\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("主密码已重置"));

    // 旧密码失效、新密码可用
    let mut old = Command::cargo_bin("linkee-vault-cli").unwrap();
    old.env("LKV_HOME", home.path())
        .env("LKV_MASTER_PASSWORD", "test-master-password")
        .arg("ls")
        .assert()
        .failure();
    let mut new = Command::cargo_bin("linkee-vault-cli").unwrap();
    new.env("LKV_HOME", home.path())
        .env("LKV_MASTER_PASSWORD", "new-master-password")
        .arg("ls")
        .assert()
        .success();
}

/// specs/044 FR-006：agent 权限三档拦截（prohibited / needs_approval 非交互拒绝；改回 allowed 放行）。
#[test]
fn agent_scope_blocks_exec_and_can_be_relaxed() {
    let home = TempDir::new().unwrap();
    bin(&home).arg("init").assert().success();
    add_item_scoped(&home, "agent-demo", "needs_approval");

    // needs_approval + 非交互 → 拒绝
    bin(&home)
        .args(["exec", "agent-demo", "--", "sh", "-c", "exit 0"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("需人工确认"));

    // 改成 prohibited → 拒绝并提示
    bin(&home)
        .args(["agent-scope", "agent-demo", "prohibited"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prohibited"));
    bin(&home)
        .args(["exec", "agent-demo", "--", "sh", "-c", "exit 0"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("禁止 AI agent 取用"));

    // 放开为 allowed → 可执行
    bin(&home)
        .args(["agent-scope", "agent-demo", "allowed"])
        .assert()
        .success();
    bin(&home)
        .args([
            "exec",
            "agent-demo",
            "--",
            "sh",
            "-c",
            "test -n \"$LKV_PASSWORD\"",
        ])
        .assert()
        .success();

    // 审计里应有 denied 记录，且不含明文
    let audit = std::fs::read_to_string(home.path().join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"result\":\"denied\""));
    assert!(!audit.contains("agent-value-123"));
}

fn add_item_scoped(home: &TempDir, name: &str, scope: &str) {
    bin(home)
        .args([
            "add",
            name,
            "--username",
            "agent-user",
            "--agent-scope",
            scope,
            "--value-stdin",
        ])
        .write_stdin("agent-value-123\n")
        .assert()
        .success();
}
