#![allow(dead_code)]

pub mod sync_harness;

use assert_cmd::Command;
use tempfile::TempDir;

pub const MASTER: &str = "test-master-password";

pub fn bin(home: &TempDir) -> Command {
    let mut c = Command::cargo_bin("linkee-vault-cli").unwrap();
    c.env("LKV_HOME", home.path())
        .env("LKV_MASTER_PASSWORD", MASTER)
        // 测试不读取本机钥匙串或其他凭据配置。
        .env_remove("LKV_ACCESS_TOKEN");
    c
}

pub fn init_offline(home: &TempDir) {
    bin(home).args(["init", "--offline"]).assert().success();
}

pub fn assert_output_has_no_secrets(output: &std::process::Output, secrets: &[&str]) {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for secret in secrets {
        assert!(!text.contains(secret), "output leaked test secret {secret}");
    }
}
