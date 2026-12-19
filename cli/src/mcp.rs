//! MCP（Model Context Protocol）stdio 服务：让 AI agent 只拿到「使用凭据」的能力。
//!
//! 安全模型：
//! 1. 只暴露 vault_list / vault_status / vault_exec / vault_generate / vault_request；
//!    **没有** reveal / copy / export，任何工具都不会把 Secret 值返回给模型。
//! 2. vault_exec 把 Secret 注入子进程环境；stdout/stderr 返回前对 Secret 做脱敏。
//! 3. 每次调用写本地审计；在线模式上报云端审计（program 记为 `mcp:<client>`）。
//! 4. MCP 不直连服务端，只读本地加密库；主密码只留在本进程内存。

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;
use linkee_vault_core::crypto;
use linkee_vault_core::keys;
use linkee_vault_core::payload::{self, AgentScope, SecretPayload};
use serde_json::{Value, json};

use crate::store::{self, VaultFile};
use crate::{ACCOUNT, open_vault_with_password, store_secret_value};

const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 30;
const MAX_EXEC_TIMEOUT_SECS: u64 = 300;

struct Server {
    vault: PathBuf,
    password: Option<Vec<u8>>,
    client_name: String,
}

/// 启动 MCP stdio 服务（行分隔 JSON-RPC 2.0）。
pub fn serve(path: PathBuf) -> Result<()> {
    let mut server = Server {
        vault: path,
        password: initial_password(),
        client_name: "mcp".to_string(),
    };
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => {
                let resp = error_response(Value::Null, -32700, "parse error");
                writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
                stdout.flush()?;
                continue;
            }
        };
        if let Some(resp) = server.handle(req) {
            writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
            stdout.flush()?;
        }
    }
    Ok(())
}

fn initial_password() -> Option<Vec<u8>> {
    if let Ok(p) = std::env::var("LKV_MASTER_PASSWORD") {
        if !p.is_empty() {
            return Some(p.into_bytes());
        }
    }
    crate::keychain::get_master_password()
}

impl Server {
    fn program(&self) -> String {
        format!("mcp:{}", self.client_name)
    }

    fn password(&self) -> Result<&[u8]> {
        self.password.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "本地库未解锁：请让使用者先运行 `lkv keychain-set`（只需一次），或设置 LKV_MASTER_PASSWORD"
            )
        })
    }

    fn open(&self) -> Result<(VaultFile, [u8; 32], Vec<u8>)> {
        open_vault_with_password(&self.vault, self.password()?)
    }

    fn handle(&mut self, req: Value) -> Option<Value> {
        let id = req.get("id").cloned();
        // 通知（notifications/initialized 等）没有 id，不返回响应。
        let id = id?;
        let method = req
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
        let result: Result<Value, (i32, String)> = match method.as_str() {
            "initialize" => {
                if let Some(name) = params
                    .pointer("/clientInfo/name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    self.client_name = name.to_string();
                }
                let requested = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                let version = match requested {
                    "2024-11-05" | "2025-03-26" | "2025-06-18" => requested,
                    _ => "2024-11-05",
                };
                Ok(json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {
                        "name": "linkee-vault",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": "Linkee Vault：AI 可以使用凭据，但看不到 Secret 明文。先调用 vault_list 查看条目，再用 vault_exec 执行命令；需要新密码时用 vault_generate；需要人类输入时用 vault_request。没有 reveal/copy/export 工具。"
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": tool_defs()})),
            "tools/call" => self.call_tool(&params),
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(v) => json!({"jsonrpc": "2.0", "id": id, "result": v}),
            Err((code, message)) => error_response(id, code, &message),
        })
    }

    fn call_tool(&self, params: &Value) -> Result<Value, (i32, String)> {
        let name = params
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or((-32602, "missing tool name".to_string()))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let result = match name {
            "vault_list" => self.tool_list(&args),
            "vault_status" => self.tool_status(),
            "vault_exec" => self.tool_exec(&args),
            "vault_generate" => self.tool_generate(&args),
            "vault_request" => self.tool_request(&args),
            _ => return Err((-32602, format!("unknown tool: {name}"))),
        };
        Ok(match result {
            Ok(v) => tool_ok(v),
            Err(e) => tool_err(e.to_string()),
        })
    }

    fn tool_list(&self, args: &Value) -> Result<Value> {
        let query = args
            .get("query")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let (file, _mk, _salt) = self.open()?;
        let mut items = Vec::new();
        for item in &file.items {
            let meta_aad = crypto::make_aad(ACCOUNT, "meta_payload", &item.id, item.rev, 1);
            let meta = payload::decrypt_meta(&file.meta_key, &item.meta_ct, &meta_aad)
                .map_err(|_| anyhow::anyhow!("条目 {} 元数据解密失败", item.id))?;
            let secret_aad = crypto::make_aad(ACCOUNT, "secret_payload", &item.id, item.rev, 1);
            let item_key = keys::derive_item_key(&file.ark, item.id.as_bytes(), item.rev);
            let secret = payload::decrypt_secret(&item_key, &item.secret_ct, &secret_aad)
                .map_err(|_| anyhow::anyhow!("条目 {} 解密失败", item.id))?;
            let secret = payload::migrate_secret_payload(&secret)?;
            if !query.is_empty() {
                let hay = format!("{} {} {}", meta.title, meta.item_type, meta.tags.join(" "))
                    .to_lowercase();
                if !hay.contains(&query) {
                    continue;
                }
            }
            let fields: Vec<Value> = secret
                .fields
                .iter()
                .map(|f| {
                    json!({
                        "key": f.key,
                        "env": f.env,
                        "hidden": f.hidden,
                    })
                })
                .collect();
            items.push(json!({
                "id": item.id,
                "title": meta.title,
                "type": meta.item_type,
                "tags": meta.tags,
                "agent_scope": AgentScope::parse(meta.agent_scope.as_deref()).to_string(),
                "fields": fields,
                "has_username": secret.username.is_some(),
                "has_password": secret.password.is_some(),
            }));
        }
        Ok(json!({
            "items": items,
            "total": items.len(),
            "note": "只返回条目名、字段名与环境变量绑定，不返回任何 Secret 值。",
        }))
    }

    fn tool_status(&self) -> Result<Value> {
        let exists = self.vault.exists();
        let mut unlocked = false;
        let mut item_count = 0usize;
        let mut mode = "unknown".to_string();
        if exists {
            if let Some(pw) = self.password.as_deref() {
                if let Ok((file, _mk, _salt)) = store::open_with_key(pw, &self.vault) {
                    unlocked = true;
                    item_count = file.items.len();
                    mode = file.mode.to_string();
                }
            }
            if mode == "unknown" {
                mode = match crate::remote::load() {
                    Ok(Some(_)) => "online".to_string(),
                    _ => "offline".to_string(),
                };
            }
        }
        let cloud = crate::remote::load().ok().flatten().map(|r| {
            json!({
                "server": r.server,
                "account_prefix": &r.account_id[..r.account_id.len().min(8)],
            })
        });
        Ok(json!({
            "vault": {
                "exists": exists,
                "unlocked": unlocked,
                "mode": mode,
                "item_count": item_count,
                "path": self.vault.display().to_string(),
            },
            "keychain": self.password.is_some(),
            "cloud": cloud,
            "mcp": {
                "server": "linkee-vault",
                "version": env!("CARGO_PKG_VERSION"),
                "tools": tool_names(),
            }
        }))
    }

    fn tool_exec(&self, args: &Value) -> Result<Value> {
        let name = args
            .get("item")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("缺少参数 item（条目名或 id）"))?;
        let command = parse_command(args.get("command"))?;
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
            .clamp(1, MAX_EXEC_TIMEOUT_SECS);

        let (file, item, meta, secret) = self.load_item(name)?;
        let scope = AgentScope::parse(meta.agent_scope.as_deref());
        if scope != AgentScope::Allowed {
            store::audit("exec", &item.id, "denied", &self.program());
            bail!(match scope {
                AgentScope::NeedsApproval =>
                    "该条目设置为「需人工确认」，MCP 无法自动取用；请由人改为 allowed，或在终端手动执行。"
                        .to_string(),
                AgentScope::Prohibited =>
                    "该条目禁止 AI agent 取用（prohibited）。".to_string(),
                AgentScope::Allowed => unreachable!(),
            });
        }
        let secret = payload::migrate_secret_payload(&secret)?;

        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..]);
        let mut secret_values = Vec::new();
        if let Some(u) = secret.username.as_deref() {
            cmd.env("LKV_USERNAME", u);
        }
        if let Some(p) = secret.password.as_deref() {
            cmd.env("LKV_PASSWORD", p);
            secret_values.push(p.to_string());
        }
        for field in &secret.fields {
            if field.value.is_empty() {
                continue;
            }
            let env = field
                .env
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("字段 {} 缺少环境变量绑定", field.key))?;
            cmd.env(env, &field.value);
            secret_values.push(field.value.clone());
        }
        cmd.env("LKV_ITEM", meta.title.clone());

        let started = Instant::now();
        let outcome = run_with_timeout(cmd, Duration::from_secs(timeout_secs))?;
        let stdout = redact(&outcome.stdout, &secret_values);
        let stderr = redact(&outcome.stderr, &secret_values);
        let result = if outcome.timed_out {
            "timeout"
        } else if outcome.code == 0 {
            "ok"
        } else {
            "error"
        };
        store::audit("exec", &item.id, result, &self.program());
        if file.mode == store::VaultMode::Online {
            let _ = crate::remote::report_exec_audit(
                &item.id,
                &file.meta_key,
                &meta.title,
                &self.program(),
                result,
            );
        }
        Ok(json!({
            "exit_code": outcome.code,
            "timed_out": outcome.timed_out,
            "duration_ms": started.elapsed().as_millis() as u64,
            "stdout": stdout,
            "stderr": stderr,
            "redacted": true,
            "note": "输出已按本次注入的 Secret 值脱敏；不会把 Secret 返回给模型。",
        }))
    }

    fn tool_generate(&self, args: &Value) -> Result<Value> {
        let name = args
            .get("item")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("缺少参数 item（条目名）"))?;
        let field = args
            .get("field")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("缺少参数 field（字段名）"))?;
        let env = args.get("env").and_then(|v| v.as_str()).map(str::to_string);
        let length = args.get("length").and_then(|v| v.as_u64()).unwrap_or(32) as usize;
        if length == 0 || length > 256 {
            bail!("生成长度必须为 1..256");
        }
        let value = crate::generate_value(length);
        let out = store_secret_value(
            &self.vault,
            self.password()?,
            name,
            field,
            env,
            value,
            &self.program(),
        )?;
        Ok(json!({
            "item": out.title,
            "item_id": out.id,
            "field": field,
            "env": args.get("env").and_then(|v| v.as_str()).map(str::to_string)
                .unwrap_or_else(|| linkee_vault_core::payload::default_env_name(field)),
            "created": out.created,
            "rev": out.rev,
            "note": "Secret 已生成并写入保险库，值未返回、未进入模型上下文。",
        }))
    }

    fn tool_request(&self, args: &Value) -> Result<Value> {
        let name = args
            .get("item")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("缺少参数 item（条目名）"))?;
        let field = args
            .get("field")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("缺少参数 field（字段名）"))?;
        let env = args.get("env").and_then(|v| v.as_str()).map(str::to_string);
        let title = args
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("Linkee Vault");
        let prompt = format!("为「{name}」输入 {field} 的值（不会显示，也不会进入 AI 上下文）");
        let value = secure_prompt(&prompt, title)?;
        if value.is_empty() {
            bail!("Secret 不能为空");
        }
        let out = store_secret_value(
            &self.vault,
            self.password()?,
            name,
            field,
            env,
            value,
            &self.program(),
        )?;
        Ok(json!({
            "item": out.title,
            "item_id": out.id,
            "field": field,
            "created": out.created,
            "rev": out.rev,
            "saved": true,
            "note": "人类已在本机安全输入；AI 未接触 Secret 值。",
        }))
    }

    fn load_item(
        &self,
        name: &str,
    ) -> Result<(
        VaultFile,
        store::StoredItem,
        payload::MetaPayload,
        SecretPayload,
    )> {
        let (file, _mk, _salt) = self.open()?;
        let item = crate::find_item(&file, name)?.clone();
        let meta_aad = crypto::make_aad(ACCOUNT, "meta_payload", &item.id, item.rev, 1);
        let meta = payload::decrypt_meta(&file.meta_key, &item.meta_ct, &meta_aad)
            .map_err(|_| anyhow::anyhow!("元数据解密失败"))?;
        let secret_aad = crypto::make_aad(ACCOUNT, "secret_payload", &item.id, item.rev, 1);
        let item_key = keys::derive_item_key(&file.ark, item.id.as_bytes(), item.rev);
        let secret = payload::decrypt_secret(&item_key, &item.secret_ct, &secret_aad)
            .map_err(|_| anyhow::anyhow!("条目解密失败"))?;
        Ok((file, item, meta, secret))
    }
}

// ── 工具定义 ─────────────────────────────────────────────────────

fn tool_defs() -> Vec<Value> {
    vec![
        json!({
            "name": "vault_list",
            "description": "列出保险库条目（只返回标题/类型/标签/字段名/env 绑定，绝不返回 Secret 值）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "可选：按标题/类型/标签过滤"}
                }
            }
        }),
        json!({
            "name": "vault_status",
            "description": "查看本地保险库状态（是否存在、是否解锁、模式、条目数、云端绑定、可用工具）。",
            "inputSchema": {"type": "object", "properties": {}}
        }),
        json!({
            "name": "vault_exec",
            "description": "用指定条目的凭据执行命令：Secret 只注入子进程环境变量，返回值会脱敏，绝不返回 Secret 明文。命令示例：[\"sh\",\"-c\",\"curl -u \\\"$LKV_USERNAME:$LKV_PASSWORD\\\" https://example.com\"]。",
            "inputSchema": {
                "type": "object",
                "required": ["item", "command"],
                "properties": {
                    "item": {"type": "string", "description": "条目名或 id"},
                    "command": {
                        "description": "命令参数数组；也接受字符串（Unix 用 sh -c，Windows 用 cmd /C）",
                        "anyOf": [
                            {"type": "array", "items": {"type": "string"}, "minItems": 1},
                            {"type": "string", "minLength": 1}
                        ]
                    },
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 300, "default": 30}
                }
            }
        }),
        json!({
            "name": "vault_generate",
            "description": "在本地生成一个随机 Secret 并写入指定条目/字段；只返回字段元数据，密码值不会进入模型上下文。适合 AI 为服务创建新密码。",
            "inputSchema": {
                "type": "object",
                "required": ["item", "field"],
                "properties": {
                    "item": {"type": "string", "description": "条目名（不存在则创建）"},
                    "field": {"type": "string", "description": "字段名，如 token / password"},
                    "env": {"type": "string", "description": "注入子进程时的环境变量名"},
                    "length": {"type": "integer", "minimum": 1, "maximum": 256, "default": 32}
                }
            }
        }),
        json!({
            "name": "vault_request",
            "description": "请人类在本机安全输入一个 Secret 并直接写入保险库；AI 只收到「已保存」，不会看到值。仅在图形会话或交互终端可用。",
            "inputSchema": {
                "type": "object",
                "required": ["item", "field"],
                "properties": {
                    "item": {"type": "string", "description": "条目名（不存在则创建）"},
                    "field": {"type": "string", "description": "字段名"},
                    "env": {"type": "string", "description": "注入子进程时的环境变量名"},
                    "title": {"type": "string", "description": "本机输入框标题"}
                }
            }
        }),
    ]
}

fn tool_names() -> Vec<&'static str> {
    vec![
        "vault_list",
        "vault_status",
        "vault_exec",
        "vault_generate",
        "vault_request",
    ]
}

fn tool_ok(value: Value) -> Value {
    let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string());
    json!({"content": [{"type": "text", "text": text}], "isError": false})
}

fn tool_err(message: String) -> Value {
    json!({"content": [{"type": "text", "text": message}], "isError": true})
}

fn error_response(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn parse_command(value: Option<&Value>) -> Result<Vec<String>> {
    match value {
        Some(Value::Array(items)) => {
            let args: Vec<String> = items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            if args.is_empty() {
                bail!("command 不能为空");
            }
            Ok(args)
        }
        Some(Value::String(s)) if !s.trim().is_empty() => {
            #[cfg(windows)]
            {
                Ok(vec!["cmd".into(), "/C".into(), s.clone()])
            }
            #[cfg(not(windows))]
            {
                Ok(vec!["sh".into(), "-c".into(), s.clone()])
            }
        }
        _ => bail!("command 必须是字符串数组或非空字符串"),
    }
}

struct ExecOutcome {
    code: i32,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

/// 带超时执行命令，并并发读取 stdout/stderr，避免管道写满死锁。
fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Result<ExecOutcome> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("执行子进程失败")?;
    let mut out = child.stdout.take().context("无法读取 stdout")?;
    let mut err = child.stderr.take().context("无法读取 stderr")?;
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.read_to_end(&mut buf);
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err.read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait().context("等待子进程失败")? {
            break Some(status);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            timed_out = true;
            break child.wait().ok();
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    Ok(ExecOutcome {
        code: status
            .as_ref()
            .and_then(|s| s.code())
            .unwrap_or(if timed_out { 124 } else { 1 }),
        stdout: cap_output(String::from_utf8_lossy(&out_bytes).to_string()),
        stderr: cap_output(String::from_utf8_lossy(&err_bytes).to_string()),
        timed_out,
    })
}

fn cap_output(mut s: String) -> String {
    if s.len() <= MAX_OUTPUT_BYTES {
        return s;
    }
    let mut end = MAX_OUTPUT_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str("\n…（输出超过 64KB，已截断）");
    s
}

/// 对输出中的 Secret 做脱敏：原值、URL 编码、标准/URL-safe base64。
fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        out = out.replace(secret, "[REDACTED]");
        let encoded = url_encode(secret);
        if encoded != *secret {
            out = out.replace(&encoded, "[REDACTED]");
        }
        for b64 in [
            base64::engine::general_purpose::STANDARD.encode(secret.as_bytes()),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.as_bytes()),
        ] {
            if !b64.is_empty() && b64 != *secret {
                out = out.replace(&b64, "[REDACTED]");
            }
        }
    }
    out
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ── 人工安全输入 ─────────────────────────────────────────────────

/// 打开本机安全输入：macOS 原生隐藏对话框；其他平台优先 zenity，再回退 TTY。
pub fn secure_prompt(prompt: &str, title: &str) -> Result<String> {
    let force_tty = std::env::var("LKV_NO_GUI").ok().as_deref() == Some("1");
    #[cfg(target_os = "macos")]
    {
        match if force_tty {
            Err(MacosPromptError::Unavailable)
        } else {
            macos_prompt(prompt, title)
        } {
            Ok(v) => return Ok(v),
            Err(MacosPromptError::Cancelled) => bail!("已取消输入"),
            Err(MacosPromptError::Unavailable) => { /* 回退 TTY */ }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if !force_tty {
            if let Ok(v) = linux_prompt(prompt, title) {
                return Ok(v);
            }
        }
    }
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(format!("{prompt}: ")).context("读取 Secret 失败");
    }
    bail!("无法打开本机安全输入：当前没有图形会话也没有交互终端；请在桌面终端执行 `lkv request`");
}

#[cfg(target_os = "macos")]
enum MacosPromptError {
    Cancelled,
    Unavailable,
}

#[cfg(target_os = "macos")]
fn macos_prompt(prompt: &str, title: &str) -> std::result::Result<String, MacosPromptError> {
    let script = format!(
        "display dialog {} default answer \"\" with hidden answer buttons {{\"取消\", \"保存\"}} default button \"保存\" with title {}",
        applescript_quote(prompt),
        applescript_quote(title)
    );
    let out = Command::new("osascript")
        .arg("-e")
        .arg(script)
        .arg("-e")
        .arg("text returned of result")
        .output();
    match out {
        Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout)
            .trim_end_matches(['\r', '\n'])
            .to_string()),
        Ok(_) => Err(MacosPromptError::Cancelled),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(MacosPromptError::Unavailable),
        Err(_) => Err(MacosPromptError::Cancelled),
    }
}

#[cfg(target_os = "macos")]
fn applescript_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

#[cfg(target_os = "linux")]
fn linux_prompt(prompt: &str, title: &str) -> Result<String> {
    let out = Command::new("zenity")
        .args(["--password", "--title", title, "--text", prompt])
        .output()
        .context("zenity 不可用")?;
    if !out.status.success() {
        bail!("已取消输入");
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_string())
}

// ── Agent 配置与探测 ─────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedAgent {
    pub id: &'static str,
    pub label: &'static str,
    pub can_write: bool,
    pub configured: bool,
    pub hint: String,
}

/// 探测本机已安装的常见 AI 编程工具（只读检查常见目录/PATH，不修改任何文件）。
pub fn detect_agents() -> Vec<DetectedAgent> {
    detect_agents_in(&home_dir())
}

fn detect_agents_in(home: &std::path::Path) -> Vec<DetectedAgent> {
    let mut found = Vec::new();

    // 1. Claude Code
    let claude_dir = home.join(".claude");
    if claude_dir.exists() || command_in_path("claude") {
        let cfg = home.join(".claude.json");
        let configured = file_contains_key(&cfg, "linkee-vault");
        found.push(DetectedAgent {
            id: "claude",
            label: "Claude Code",
            can_write: false,
            configured,
            hint: "打印 `claude mcp add` 命令".into(),
        });
    }

    // 2. Cursor
    let cursor_dir = home.join(".cursor");
    let cursor_cfg = cursor_dir.join("mcp.json");
    if cursor_dir.exists() || std::path::Path::new("/Applications/Cursor.app").exists() {
        found.push(DetectedAgent {
            id: "cursor",
            label: "Cursor",
            can_write: true,
            configured: file_contains_key(&cursor_cfg, "linkee-vault"),
            hint: cursor_cfg.display().to_string(),
        });
    }

    // 3. Windsurf
    let windsurf_dir = home.join(".codeium/windsurf");
    let windsurf_cfg = windsurf_dir.join("mcp_config.json");
    if windsurf_dir.exists() || std::path::Path::new("/Applications/Windsurf.app").exists() {
        found.push(DetectedAgent {
            id: "windsurf",
            label: "Windsurf",
            can_write: true,
            configured: file_contains_key(&windsurf_cfg, "linkee-vault"),
            hint: windsurf_cfg.display().to_string(),
        });
    }

    // 4. Codex CLI
    let codex_dir = home.join(".codex");
    let codex_cfg = codex_dir.join("config.toml");
    if codex_dir.exists() || command_in_path("codex") {
        found.push(DetectedAgent {
            id: "codex",
            label: "Codex CLI",
            can_write: false,
            configured: file_contains_key(&codex_cfg, "linkee-vault"),
            hint: "打印 ~/.codex/config.toml 片段".into(),
        });
    }

    // 5. pi
    let pi_dir = home.join(".pi");
    let pi_cfg = home.join(".pi/agent/mcp.json");
    if pi_dir.exists() || command_in_path("pi") {
        found.push(DetectedAgent {
            id: "pi",
            label: "pi",
            can_write: true,
            configured: file_contains_key(&pi_cfg, "linkee-vault"),
            hint: pi_cfg.display().to_string(),
        });
    }

    found
}

fn command_in_path(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    #[cfg(windows)]
    let candidates = [format!("{name}.exe"), format!("{name}.cmd"), name.to_string()];
    #[cfg(not(windows))]
    let candidates = [name.to_string()];
    std::env::split_paths(&paths).any(|dir| candidates.iter().any(|c| dir.join(c).is_file()))
}

fn file_contains_key(path: &std::path::Path, needle: &str) -> bool {
    std::fs::read_to_string(path)
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

/// 打印本机探测到的 AI 工具与一键接入建议。
pub fn print_detected_agents() {
    let agents = detect_agents();
    if agents.is_empty() {
        println!("未在本机探测到常见 AI 编程工具（支持 pi / claude / cursor / windsurf / codex）。");
        println!("可手动查看配置：lkv setup --agent cursor --print-config");
        return;
    }
    println!("探测到以下本机 AI 工具：");
    for a in &agents {
        let status = if a.configured { "已配置" } else { "未配置" };
        let action = if a.can_write {
            format!("lkv setup --agent {} --write", a.id)
        } else {
            format!("lkv setup --agent {}", a.id)
        };
        println!("  - {:<12} [{}]  ({})  → {}", a.label, status, a.hint, action);
    }
}

/// 生成/写入 MCP 配置。默认只打印，`--write` 才写文件。
pub fn setup(agent: &str, print_config: bool, write: bool, force: bool) -> Result<()> {
    let exe = std::env::current_exe()
        .context("无法获取 lkv 可执行文件路径")?
        .display()
        .to_string();
    let agent = agent.trim().to_ascii_lowercase();
    if agent == "codex" {
        if write && !print_config {
            bail!(
                "Codex CLI 使用 TOML 配置，请运行 `lkv setup --agent codex` 复制片段到 ~/.codex/config.toml（本工具不直接改写 TOML 以避免破坏现有配置）"
            );
        }
        println!("请将以下片段添加到 ~/.codex/config.toml：");
        println!();
        println!("[mcp_servers.linkee-vault]");
        println!("command = {}", serde_json::to_string(&exe)?);
        println!("args = [\"mcp\"]");
        return Ok(());
    }
    let entry = match agent.as_str() {
        "pi" | "cursor" => json!({
            "type": "stdio",
            "command": exe,
            "args": ["mcp"]
        }),
        "claude" | "windsurf" => json!({
            "command": exe,
            "args": ["mcp"]
        }),
        _ => bail!("不支持的 agent：{agent}（可选 pi / claude / cursor / windsurf / codex）"),
    };
    let config = json!({"mcpServers": {"linkee-vault": entry.clone()}});
    if print_config || !write {
        match agent.as_str() {
            "claude" => {
                println!("Claude Code 请执行：");
                println!(
                    "claude mcp add linkee-vault -- {} mcp",
                    shell_quote(
                        &config["mcpServers"]["linkee-vault"]["command"]
                            .as_str()
                            .unwrap_or("lkv")
                    )
                );
                println!("\n等价配置：\n{}", serde_json::to_string_pretty(&config)?);
            }
            _ => println!("{}", serde_json::to_string_pretty(&config)?),
        }
        if !write {
            println!(
                "\n提示：加 --write 可直接写入对应配置文件（pi: ~/.pi/agent/mcp.json，cursor: ~/.cursor/mcp.json，windsurf: ~/.codeium/windsurf/mcp_config.json）。"
            );
        }
        return Ok(());
    }
    if agent == "claude" {
        bail!(
            "Claude Code 请使用 `lkv setup --agent claude` 输出的 `claude mcp add` 命令写入；本工具不直接改 ~/.claude.json"
        );
    }
    let path = match agent.as_str() {
        "pi" => home_dir().join(".pi/agent/mcp.json"),
        "cursor" => home_dir().join(".cursor/mcp.json"),
        "windsurf" => home_dir().join(".codeium/windsurf/mcp_config.json"),
        _ => unreachable!(),
    };
    write_mcp_json_config(&path, &entry, force, &agent, &exe)
}

fn write_mcp_json_config(
    path: &std::path::Path,
    entry: &Value,
    force: bool,
    agent: &str,
    exe: &str,
) -> Result<()> {
    let mut root: Value = if path.exists() {
        let raw = std::fs::read_to_string(path).context("读取现有 MCP 配置失败")?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    if root.get("mcpServers").is_none() {
        root["mcpServers"] = json!({});
    }
    if root["mcpServers"].get("linkee-vault").is_some() && !force {
        bail!(
            "{} 已存在 linkee-vault 配置；如需覆盖请加 --force（现有配置未改动）",
            path.display()
        );
    }
    root["mcpServers"]["linkee-vault"] = entry.clone();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    if path.exists() {
        let backup = path.with_extension(format!(
            "json.bak-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ));
        std::fs::copy(path, &backup).ok();
        println!("已备份原配置：{}", backup.display());
    }
    std::fs::write(path, serde_json::to_string_pretty(&root)?)
        .with_context(|| format!("写入 {} 失败", path.display()))?;
    println!("已写入 {}（linkee-vault → {} mcp）", path.display(), exe);
    println!("重启 {agent} 后即可在 MCP 工具列表看到 vault_* 工具。");
    Ok(())
}

fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn shell_quote(s: &str) -> String {
    if s.contains([' ', '\'', '"']) {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_list_never_contains_secret_tools() {
        let names: Vec<String> = tool_defs()
            .iter()
            .filter_map(|v| v.get("name").and_then(|x| x.as_str()).map(str::to_string))
            .collect();
        for name in &names {
            assert!(!name.contains("reveal"), "禁止暴露 reveal：{name}");
            assert!(!name.contains("copy"), "禁止暴露 copy：{name}");
            assert!(!name.contains("export"), "禁止暴露 export：{name}");
        }
        assert_eq!(
            names,
            vec![
                "vault_list",
                "vault_status",
                "vault_exec",
                "vault_generate",
                "vault_request"
            ]
        );
    }

    #[test]
    fn redacts_plain_urlencoded_and_base64_secret() {
        let secret = "s3cret value/+";
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let url = url_encode(secret);
        let text = format!("plain={secret} url={url} b64={b64}");
        let out = redact(&text, &[secret.to_string()]);
        assert!(!out.contains(secret));
        assert!(!out.contains(&url));
        assert!(!out.contains(&b64));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn parse_command_accepts_array_and_string() {
        assert_eq!(
            parse_command(Some(&json!(["sh", "-c", "echo hi"]))).unwrap(),
            vec!["sh", "-c", "echo hi"]
        );
        let from_string = parse_command(Some(&json!("echo hi"))).unwrap();
        assert!(!from_string.is_empty());
        assert!(parse_command(Some(&json!([]))).is_err());
        assert!(parse_command(None).is_err());
    }

    #[test]
    fn cap_output_respects_utf8_boundary() {
        let s = "安".repeat(MAX_OUTPUT_BYTES);
        let out = cap_output(s);
        assert!(out.len() <= MAX_OUTPUT_BYTES + 64);
        assert!(out.ends_with("已截断）"));
    }

    #[test]
    fn detects_agents_and_writes_config_safely_with_backup() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".codeium/windsurf")).unwrap();
        std::fs::create_dir_all(dir.path().join(".cursor")).unwrap();
        let detected = detect_agents_in(dir.path());
        assert!(detected.iter().any(|a| a.id == "windsurf" && !a.configured));
        assert!(detected.iter().any(|a| a.id == "cursor" && !a.configured));

        let cfg = dir.path().join(".codeium/windsurf/mcp_config.json");
        std::fs::write(&cfg, r#"{"mcpServers":{"other":{"command":"foo"}}}"#).unwrap();
        let entry = json!({"command": "/usr/local/bin/lkv", "args": ["mcp"]});
        write_mcp_json_config(&cfg, &entry, false, "windsurf", "/usr/local/bin/lkv").unwrap();
        // 再次写入无 --force 应拒绝且保留原文件
        assert!(write_mcp_json_config(&cfg, &entry, false, "windsurf", "/usr/local/bin/lkv").is_err());
        let saved: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(saved["mcpServers"]["other"].is_object());
        assert_eq!(saved["mcpServers"]["linkee-vault"]["args"], json!(["mcp"]));
        // 再次探测应显示 windsurf 已配置
        let detected_after = detect_agents_in(dir.path());
        assert!(detected_after.iter().any(|a| a.id == "windsurf" && a.configured));
    }
}
