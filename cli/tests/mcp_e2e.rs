//! 063：MCP 工具面与输出脱敏的端到端测试。
use assert_cmd::Command;
use serde_json::{Value, json};
use tempfile::TempDir;

fn bin(home: &TempDir) -> Command {
    let mut c = Command::cargo_bin("linkee-vault-cli").unwrap();
    c.env("LKV_HOME", home.path())
        .env("LKV_MASTER_PASSWORD", "mcp-e2e-master-pass")
        .env("LKV_NO_GUI", "1");
    c
}

fn setup() -> TempDir {
    let tmp = TempDir::new().unwrap();
    bin(&tmp).args(["init", "--offline"]).assert().success();
    bin(&tmp)
        .args([
            "set",
            "demo",
            "password",
            "--env",
            "DEMO_PASS",
            "--value-stdin",
        ])
        .write_stdin("mcp-secret-value-456\n")
        .assert()
        .success();
    tmp
}

fn mcp(home: &TempDir, requests: &[Value]) -> Vec<Value> {
    let input = requests
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let out = bin(home)
        .arg("mcp")
        .write_stdin(input)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect()
}

fn call(name: &str, args: Value) -> Value {
    json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":name,"arguments":args}})
}

#[test]
fn mcp_tool_surface_has_no_secret_tools() {
    let home = setup();
    let out = mcp(
        &home,
        &[json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})],
    );
    let names: Vec<String> = out[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        [
            "vault_list",
            "vault_status",
            "vault_exec",
            "vault_generate",
            "vault_request"
        ]
    );
    for bad in ["reveal", "copy", "export"] {
        assert!(names.iter().all(|n| !n.contains(bad)), "禁止工具 {bad}");
    }
    let unknown = mcp(&home, &[call("vault_reveal", json!({"item":"demo"}))]);
    assert_eq!(unknown[0]["error"]["code"], -32602);
}

#[test]
fn mcp_exec_redacts_secret_and_list_hides_values() {
    let home = setup();
    let out = mcp(
        &home,
        &[
            call(
                "vault_exec",
                json!({"item":"demo","command":["sh","-c","echo $DEMO_PASS"]}),
            ),
            call("vault_list", json!({})),
        ],
    );
    let exec_text = out[0]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !exec_text.contains("mcp-secret-value-456"),
        "exec 返回了明文"
    );
    assert!(exec_text.contains("[REDACTED]"), "exec 未脱敏");
    let list_text = out[1]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !list_text.contains("mcp-secret-value-456"),
        "list 返回了明文"
    );
    assert!(list_text.contains("DEMO_PASS"));
}

#[test]
fn mcp_generate_never_returns_value() {
    let home = setup();
    let out = mcp(
        &home,
        &[call(
            "vault_generate",
            json!({"item":"generated","field":"token","env":"GEN_TOKEN","length":48}),
        )],
    );
    let text = out[0]["result"]["content"][0]["text"].as_str().unwrap();
    let value: Value = serde_json::from_str(text).unwrap();
    assert_eq!(value["created"], true);
    assert_eq!(value["field"], "token");
    assert!(!text.contains("mcp-secret-value-456"));
    assert!(value.get("value").is_none() && value.get("secret").is_none());
}
