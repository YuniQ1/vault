//! 集成测试：`lkv import-env` 与 `lkv setup --detect / windsurf / codex`（specs/072）。

mod common;

use assert_cmd::Command;
use tempfile::tempdir;

fn lkv_cmd() -> Command {
    Command::cargo_bin("linkee-vault-cli").unwrap()
}

fn lkv(home: &std::path::Path) -> Command {
    let mut cmd = lkv_cmd();
    cmd.env("LKV_HOME", home)
        .env_remove("LKV_MASTER_PASSWORD")
        .env_remove("LKV_ACCESS_TOKEN");
    cmd
}

fn assert_no_secret(out: &std::process::Output, secrets: &[&str]) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for s in secrets {
        assert!(!stdout.contains(s), "stdout 泄漏明文：{s}");
        assert!(!stderr.contains(s), "stderr 泄漏明文：{s}");
    }
}

#[test]
fn import_env_roundtrip_dry_run_merge_overwrite_and_example() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("vault-home");
    let pw = "test-master-password-072\n";

    // 初始化离线库（非交互兼容）
    let init = lkv(&home)
        .args(["--password-stdin", "init", "--offline", "--no-wizard"])
        .write_stdin(pw)
        .output()
        .unwrap();
    assert!(init.status.success(), "{:?}", init);

    let env_path = dir.path().join(".env");
    let s1 = "secret-openai-998877";
    let s2 = "postgres://u:pass=with=eq@localhost:5432/db";
    let s3 = "reserved-secret-never-leak";
    std::fs::write(
        &env_path,
        format!(
            "# Project secrets\nexport OPENAI_API_KEY=\"{s1}\"\nDATABASE_URL={s2}\nLKV_PASSWORD={s3}\nEMPTY_VAR=\n"
        ),
    )
    .unwrap();

    // 1. dry-run：不需要主密码、不改库、绝不输出明文
    let dry = lkv(&home)
        .args([
            "import-env",
            env_path.to_str().unwrap(),
            "--as",
            "demo-app",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success(), "{:?}", dry);
    assert_no_secret(&dry, &[s1, s2, s3]);
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("OPENAI_API_KEY"));
    assert!(dry_out.contains("DATABASE_URL"));

    // 2. 正式导入 + 生成 .env.example
    let ex_path = dir.path().join(".env.example");
    let imp = lkv(&home)
        .args([
            "--password-stdin",
            "import-env",
            env_path.to_str().unwrap(),
            "--as",
            "demo-app",
            "--create-example",
            ex_path.to_str().unwrap(),
        ])
        .write_stdin(pw)
        .output()
        .unwrap();
    assert!(imp.status.success(), "{:?}", imp);
    assert_no_secret(&imp, &[s1, s2, s3]);

    // 校验 .env.example 不含任何真值
    let ex_text = std::fs::read_to_string(&ex_path).unwrap();
    assert!(ex_text.contains("OPENAI_API_KEY=\n"));
    assert!(ex_text.contains("DATABASE_URL=\n"));
    assert!(!ex_text.contains(s1));
    assert!(!ex_text.contains(s2));
    assert!(!ex_text.contains(s3));

    // 校验审计日志不含明文
    let audit = std::fs::read_to_string(home.join("audit.jsonl")).unwrap();
    assert!(audit.contains("import_env"));
    assert!(!audit.contains(s1) && !audit.contains(s2) && !audit.contains(s3));

    // 3. 用 lkv exec 验证子进程拿到准确环境变量
    let exec = lkv(&home)
        .args([
            "--password-stdin",
            "exec",
            "demo-app",
            "--",
            "sh",
            "-c",
            &format!(
                "test \"$OPENAI_API_KEY\" = '{s1}' && test \"$DATABASE_URL\" = '{s2}' && test \"$LKV_ITEM\" = 'demo-app'"
            ),
        ])
        .write_stdin(pw)
        .output()
        .unwrap();
    assert!(exec.status.success(), "{:?}", exec);
    assert_no_secret(&exec, &[s1, s2, s3]);

    // 4. 重复导入未指定 --merge/--overwrite 时拒绝
    let dup = lkv(&home)
        .args([
            "--password-stdin",
            "import-env",
            env_path.to_str().unwrap(),
            "--as",
            "demo-app",
        ])
        .write_stdin(pw)
        .output()
        .unwrap();
    assert!(!dup.status.success());
    assert_no_secret(&dup, &[s1, s2, s3]);

    // 5. --merge 更新已有键并追加新键，同时保留旧键 DATABASE_URL
    let env2 = dir.path().join(".env.patch");
    let s1_new = "secret-openai-updated-1122";
    let s4 = "secret-redis-token-3344";
    std::fs::write(&env2, format!("OPENAI_API_KEY={s1_new}\nREDIS_TOKEN={s4}\n")).unwrap();
    let merged = lkv(&home)
        .args([
            "--password-stdin",
            "import-env",
            env2.to_str().unwrap(),
            "--as",
            "demo-app",
            "--merge",
        ])
        .write_stdin(pw)
        .output()
        .unwrap();
    assert!(merged.status.success(), "{:?}", merged);
    assert_no_secret(&merged, &[s1_new, s4]);

    let exec2 = lkv(&home)
        .args([
            "--password-stdin",
            "exec",
            "demo-app",
            "--",
            "sh",
            "-c",
            &format!(
                "test \"$OPENAI_API_KEY\" = '{s1_new}' && test \"$DATABASE_URL\" = '{s2}' && test \"$REDIS_TOKEN\" = '{s4}'"
            ),
        ])
        .write_stdin(pw)
        .output()
        .unwrap();
    assert!(exec2.status.success(), "{:?}", exec2);

    // 6. --overwrite 整组替换（旧键 DATABASE_URL 不再存在）
    let ov = lkv(&home)
        .args([
            "--password-stdin",
            "import-env",
            env2.to_str().unwrap(),
            "--as",
            "demo-app",
            "--overwrite",
        ])
        .write_stdin(pw)
        .output()
        .unwrap();
    assert!(ov.status.success(), "{:?}", ov);
    let exec3 = lkv(&home)
        .args([
            "--password-stdin",
            "exec",
            "demo-app",
            "--",
            "sh",
            "-c",
            &format!(
                "test \"$OPENAI_API_KEY\" = '{s1_new}' && test \"$REDIS_TOKEN\" = '{s4}' && test -z \"${{DATABASE_URL:-}}\""
            ),
        ])
        .write_stdin(pw)
        .output()
        .unwrap();
    assert!(exec3.status.success(), "{:?}", exec3);
}

#[test]
fn setup_supports_detect_windsurf_and_codex() {
    let dir = tempdir().unwrap();
    let fake_home = dir.path();
    std::fs::create_dir_all(fake_home.join(".codeium/windsurf")).unwrap();
    std::fs::create_dir_all(fake_home.join(".codex")).unwrap();

    let det = lkv_cmd()
        .env("HOME", fake_home)
        .args(["setup", "--detect"])
        .output()
        .unwrap();
    assert!(det.status.success(), "{:?}", det);
    let det_out = String::from_utf8_lossy(&det.stdout);
    assert!(det_out.contains("Windsurf"));
    assert!(det_out.contains("Codex CLI"));

    // windsurf --write 写入正确路径
    let ws = lkv_cmd()
        .env("HOME", fake_home)
        .args(["setup", "--agent", "windsurf", "--write"])
        .output()
        .unwrap();
    assert!(ws.status.success(), "{:?}", ws);
    let cfg = std::fs::read_to_string(fake_home.join(".codeium/windsurf/mcp_config.json")).unwrap();
    assert!(cfg.contains("linkee-vault"));
    assert!(cfg.contains("\"mcp\""));

    // codex 输出 TOML 配置片段
    let cdx = lkv_cmd()
        .env("HOME", fake_home)
        .args(["setup", "--agent", "codex"])
        .output()
        .unwrap();
    assert!(cdx.status.success(), "{:?}", cdx);
    let cdx_out = String::from_utf8_lossy(&cdx.stdout);
    assert!(cdx_out.contains("[mcp_servers.linkee-vault]"));
}
