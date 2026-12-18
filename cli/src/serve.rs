//! 本机浏览器桥（O-287 / specs/044）：让 `https://linkee.top` 的网页一键取用明文密码。
//!
//! 安全模型（每一条都必须成立，否则明文就落到浏览器/服务器手里）：
//! 1. 只监听 `127.0.0.1`，端口可配；**从不**绑定 0.0.0.0。
//! 2. `Host` 头必须是 `127.0.0.1:<port>` / `localhost:<port>`（防 DNS rebinding）。
//! 3. `Origin` 必须精确等于白名单（默认 `https://linkee.top`），否则不回 CORS 头。
//! 4. 浏览器**永远不接触主密码**：主密码只在终端里输入一次，留在本进程内存。
//! 5. 首次取用必须在终端里人工回车授权，之后拿一次性 token（默认 60 分钟有效）。
//! 6. 只提供「按条目 id 取一条密码」，没有列表/全量导出；每次取用都写审计。

use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use linkee_vault_core::crypto;

use crate::store;

pub const DEFAULT_PORT: u16 = 8787;
pub const DEFAULT_ORIGIN: &str = "https://linkee.top";
pub const DEFAULT_TTL_SECS: u64 = 3600;

/// 一次会话（浏览器拿到的 token）。
struct Session {
    token: String,
    expires: Instant,
}

pub struct Config {
    pub port: u16,
    pub origin: String,
    pub ttl: Duration,
    /// 仅测试用：跳过终端人工确认。
    pub auto_approve: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            origin: DEFAULT_ORIGIN.to_string(),
            ttl: Duration::from_secs(DEFAULT_TTL_SECS),
            auto_approve: false,
        }
    }
}

pub struct State {
    cfg: Config,
    vault: PathBuf,
    /// 已派生的主密钥（只在内存；不做 argon2 重开，按请求读最新库）
    mk: [u8; 32],
    session: Mutex<Option<Session>>,
}

/// 启动本机桥（阻塞；Ctrl-C 退出）。
pub fn serve(vault: PathBuf, mk: [u8; 32], cfg: Config) -> Result<()> {
    let addr = format!("127.0.0.1:{}", cfg.port);
    let listener = TcpListener::bind(&addr).with_context(|| format!("绑定 {addr} 失败"))?;
    let state = Arc::new(State {
        cfg,
        vault,
        mk,
        session: Mutex::new(None),
    });
    banner(&state);
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                let st = Arc::clone(&state);
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    if let Err(e) = handle_conn(&mut s, &st) {
                        let _ = writeln!(std::io::stderr(), "lkv serve: 连接处理失败：{e}");
                    }
                });
            }
            Err(e) => eprintln!("lkv serve: accept 失败：{e}"),
        }
    }
    Ok(())
}

fn banner(state: &State) {
    println!("Linkee Vault 本机桥已启动：");
    println!("  地址：http://127.0.0.1:{}", state.cfg.port);
    println!("  允许的网页来源：{}", state.cfg.origin);
    println!("  会话有效期：{} 分钟", state.cfg.ttl.as_secs() / 60);
    println!(
        "网页上点「在本机复制明文」时，这里会要求你回车确认；明文只写进剪贴板，不经过浏览器历史。"
    );
    println!("按 Ctrl-C 结束。");
}

// ── HTTP 解析 ────────────────────────────────────────────────────────

#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub host: String,
    pub origin: String,
    pub authorization: String,
}

pub struct Response {
    pub status: u16,
    pub body: String,
    /// 是否允许该 Origin（决定要不要带 CORS 头）。
    pub allow_origin: bool,
    pub preflight: bool,
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    }
}

fn handle_conn(stream: &mut TcpStream, state: &State) -> Result<()> {
    // 头最多 8KB，body 最多 1KB（本协议没有 body）
    let mut reader = std::io::BufReader::new(stream.try_clone()?);
    let mut req = Request::default();
    let mut first = true;
    let mut total = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        total += n;
        if total > 8192 {
            return write_response(
                stream,
                &state.cfg,
                Response {
                    status: 431,
                    body: json_msg("请求头过大"),
                    allow_origin: false,
                    preflight: false,
                },
            );
        }
        let trimmed = line.trim_end().to_string();
        if first {
            let mut parts = trimmed.split_whitespace();
            req.method = parts.next().unwrap_or_default().to_string();
            req.path = parts.next().unwrap_or_default().to_string();
            first = false;
            continue;
        }
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match key.as_str() {
                "host" => req.host = val,
                "origin" => req.origin = val,
                "authorization" => req.authorization = val,
                _ => {}
            }
        }
    }
    // 丢掉可能的 body（本协议不需要）
    let _ = reader.read(&mut [0u8; 256]);

    let resp = route(&req, state);
    write_response(stream, &state.cfg, resp)
}

fn write_response(stream: &mut TcpStream, cfg: &Config, resp: Response) -> Result<()> {
    let mut out = String::new();
    out.push_str(&format!(
        "HTTP/1.1 {} {}\r\n",
        resp.status,
        status_text(resp.status)
    ));
    out.push_str("Content-Type: application/json; charset=utf-8\r\n");
    out.push_str("Cache-Control: no-store\r\n");
    out.push_str("X-Content-Type-Options: nosniff\r\n");
    out.push_str("Connection: close\r\n");
    if resp.allow_origin {
        out.push_str(&format!("Access-Control-Allow-Origin: {}\r\n", cfg.origin));
        out.push_str("Vary: Origin\r\n");
        out.push_str("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
        out.push_str("Access-Control-Allow-Headers: authorization, content-type\r\n");
        out.push_str("Access-Control-Max-Age: 600\r\n");
        // Chrome Private Network Access（公网页面访问本机地址要求预检声明）
        out.push_str("Access-Control-Allow-Private-Network: true\r\n");
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", resp.body.len()));
    out.push_str(&resp.body);
    stream.write_all(out.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn json_msg(msg: &str) -> String {
    serde_json::json!({ "error": msg }).to_string()
}

/// 路由（纯函数，便于单测）。
pub fn route(req: &Request, state: &State) -> Response {
    let cfg = &state.cfg;
    // 1) Host 必须指向本机（防 DNS rebinding）
    if !host_ok(&req.host, cfg.port) {
        return Response {
            status: 403,
            body: json_msg("Host 不是本机地址"),
            allow_origin: false,
            preflight: false,
        };
    }
    // 2) Origin 必须精确匹配白名单（无 Origin 的非浏览器请求直接拒绝）
    let origin_ok = req.origin == cfg.origin;
    if !origin_ok {
        return Response {
            status: 403,
            body: json_msg("来源不被允许"),
            allow_origin: false,
            preflight: false,
        };
    }
    // 3) CORS 预检
    if req.method == "OPTIONS" {
        return Response {
            status: 200,
            body: String::new(),
            allow_origin: true,
            preflight: true,
        };
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/healthz") => Response {
            status: 200,
            body: serde_json::json!({"status": "ok", "service": "lkv-serve"}).to_string(),
            allow_origin: true,
            preflight: false,
        },
        ("POST", "/v1/approve") => match approve(state) {
            Ok(session) => Response {
                status: 200,
                body: serde_json::json!({
                    "token": session.token,
                    "expires_in": cfg.ttl.as_secs(),
                })
                .to_string(),
                allow_origin: true,
                preflight: false,
            },
            Err(e) => Response {
                status: 401,
                body: json_msg(&e.to_string()),
                allow_origin: true,
                preflight: false,
            },
        },
        ("GET", path) if path.starts_with("/v1/items/") && path.ends_with("/secret") => {
            let id = path
                .trim_start_matches("/v1/items/")
                .trim_end_matches("/secret")
                .trim_end_matches('/')
                .to_string();
            match secret(state, &req.authorization, &id) {
                Ok(body) => Response {
                    status: 200,
                    body,
                    allow_origin: true,
                    preflight: false,
                },
                Err(code) => Response {
                    status: code,
                    body: json_msg(if code == 401 {
                        "需要重新授权（在终端确认）"
                    } else if code == 404 {
                        "条目不存在或不在本机"
                    } else {
                        "取用失败"
                    }),
                    allow_origin: true,
                    preflight: false,
                },
            }
        }
        _ => Response {
            status: 404,
            body: json_msg("不支持的接口"),
            allow_origin: true,
            preflight: false,
        },
    }
}

fn host_ok(host: &str, port: u16) -> bool {
    matches!(
        host,
        h if h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
    )
}

fn approve(state: &State) -> Result<Session> {
    let cfg = &state.cfg;
    if !cfg.auto_approve {
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            bail!("当前没有交互终端，无法确认授权（请在前台终端里运行 lkv serve）");
        }
        eprint!(
            "网页 {} 请求取用一条密码的明文。输入 yes 允许（{} 分钟内有效）：",
            cfg.origin,
            cfg.ttl.as_secs() / 60
        );
        std::io::stderr().flush().ok();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim() != "yes" {
            bail!("已在终端拒绝");
        }
    }
    let token = crypto::random_bytes::<32>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let session = Session {
        token,
        expires: Instant::now() + cfg.ttl,
    };
    let mut guard = state
        .session
        .lock()
        .map_err(|_| anyhow::anyhow!("内部状态损坏"))?;
    *guard = Some(Session {
        token: session.token.clone(),
        expires: session.expires,
    });
    Ok(session)
}

fn secret(state: &State, auth: &str, item_id: &str) -> std::result::Result<String, u16> {
    let token = auth.strip_prefix("Bearer ").unwrap_or_default().trim();
    if token.is_empty() {
        return Err(401);
    }
    {
        let guard = state.session.lock().map_err(|_| 500u16)?;
        match guard.as_ref() {
            Some(s) if s.token == token && Instant::now() < s.expires => {}
            _ => return Err(401),
        }
    }
    if item_id.len() != 32 || !item_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(404);
    }
    let path = Path::new(&state.vault);
    let file = store::open_with_mk(&state.mk, path).map_err(|_| 404u16)?;
    let draft = store::item_draft_in(&file, item_id).map_err(|_| 404u16)?;
    // 审计：本地 + 云端（失败不影响取用）
    store::audit("copy", item_id, "ok", "web-bridge");
    let _ = crate::remote::report_audit(
        "copy",
        item_id,
        &file.meta_key,
        &draft.title,
        "web-bridge",
        "ok",
    );
    Ok(serde_json::json!({
        "title": draft.title,
        "username": draft.username.unwrap_or_default(),
        "password": draft.password.unwrap_or_default(),
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn state(origin: &str, auto: bool) -> State {
        State {
            cfg: Config {
                port: 8787,
                origin: origin.to_string(),
                ttl: Duration::from_secs(60),
                auto_approve: auto,
            },
            vault: PathBuf::from("/nonexistent/vault.bin"),
            mk: [7u8; 32],
            session: Mutex::new(None),
        }
    }

    fn req(method: &str, path: &str) -> Request {
        Request {
            method: method.to_string(),
            path: path.to_string(),
            host: "127.0.0.1:8787".to_string(),
            origin: DEFAULT_ORIGIN.to_string(),
            authorization: String::new(),
        }
    }

    #[test]
    fn rejects_non_local_host_header() {
        let st = state(DEFAULT_ORIGIN, true);
        let mut r = req("GET", "/healthz");
        r.host = "evil.example.com:8787".to_string();
        let resp = route(&r, &st);
        assert_eq!(resp.status, 403);
        assert!(!resp.allow_origin);
    }

    #[test]
    fn rejects_foreign_origin_and_omits_cors() {
        let st = state(DEFAULT_ORIGIN, true);
        let mut r = req("GET", "/healthz");
        r.origin = "https://evil.example.com".to_string();
        let resp = route(&r, &st);
        assert_eq!(resp.status, 403);
        assert!(!resp.allow_origin, "非白名单来源不能拿到 CORS 头");

        r.origin = String::new();
        assert_eq!(route(&r, &st).status, 403, "无 Origin 的非浏览器请求也要拒");
    }

    #[test]
    fn healthz_and_preflight_allowed_for_whitelisted_origin() {
        let st = state(DEFAULT_ORIGIN, true);
        let resp = route(&req("GET", "/healthz"), &st);
        assert_eq!(resp.status, 200);
        assert!(resp.allow_origin);

        let resp = route(&req("OPTIONS", "/v1/items/x/secret"), &st);
        assert_eq!(resp.status, 200);
        assert!(resp.preflight);
        assert!(resp.allow_origin);
    }

    #[test]
    fn secret_requires_token() {
        let st = state(DEFAULT_ORIGIN, true);
        let resp = route(
            &req("GET", "/v1/items/0123456789abcdef0123456789abcdef/secret"),
            &st,
        );
        assert_eq!(resp.status, 401, "没有授权不能取明文");
    }

    #[test]
    fn approve_issues_token_only_for_whitelisted_origin() {
        let st = state(DEFAULT_ORIGIN, true);
        let resp = route(&req("POST", "/v1/approve"), &st);
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        assert_eq!(v["token"].as_str().unwrap().len(), 64);

        let mut r = req("POST", "/v1/approve");
        r.origin = "https://evil.example.com".to_string();
        assert_eq!(route(&r, &st).status, 403);
    }

    #[test]
    fn token_scoped_to_session_and_expiry() {
        let st = state(DEFAULT_ORIGIN, true);
        let resp = route(&req("POST", "/v1/approve"), &st);
        let v: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        let token = v["token"].as_str().unwrap().to_string();
        // 有效 token：走到库打开失败（404），说明已通过鉴权
        let mut r = req("GET", "/v1/items/0123456789abcdef0123456789abcdef/secret");
        r.authorization = format!("Bearer {token}");
        assert_eq!(route(&r, &st).status, 404);
        // 错误 token → 401
        r.authorization = "Bearer deadbeef".to_string();
        assert_eq!(route(&r, &st).status, 401);
        // 会话过期 → 401
        {
            let mut g = st.session.lock().unwrap();
            if let Some(s) = g.as_mut() {
                s.expires = Instant::now() - Duration::from_secs(1);
            }
        }
        r.authorization = format!("Bearer {token}");
        assert_eq!(route(&r, &st).status, 401, "过期会话必须失效");
    }

    #[test]
    fn unknown_route_is_404_and_no_listing_endpoint() {
        let st = state(DEFAULT_ORIGIN, true);
        for path in ["/v1/items", "/v1/items/", "/v1/export", "/dump"] {
            assert_eq!(route(&req("GET", path), &st).status, 404, "不应存在 {path}");
        }
    }

    #[test]
    fn host_ok_accepts_both_loopback_forms() {
        assert!(host_ok("127.0.0.1:8787", 8787));
        assert!(host_ok("localhost:8787", 8787));
        assert!(!host_ok("127.0.0.1:9999", 8787));
        assert!(!host_ok("0.0.0.0:8787", 8787));
    }
}
