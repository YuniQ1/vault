//! auth-service OIDC 登录（授权码 + PKCE + 本机 loopback 回调 + DCR）。
//!
//! 仅本机使用：不把 access/refresh token 写入日志；auth.json 权限 0600。

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Vault 服务登记的资源指示器（RFC 8707）：access token 的 aud 必须是它。
const VAULT_RESOURCE: &str = "https://linkee.top/vault";

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Auth {
    pub issuer: String,
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub expires_at: u64,
    pub account_id: String,
    #[serde(default)]
    pub client_id: String,
}

pub fn auth_path() -> PathBuf {
    crate::store::home_dir().join("auth.json")
}

pub fn load() -> Result<Option<Auth>> {
    let p = auth_path();
    if !p.exists() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&std::fs::read_to_string(p)?)?))
}

pub fn save(a: &Auth) -> Result<()> {
    std::fs::create_dir_all(crate::store::home_dir())?;
    let p = auth_path();
    std::fs::write(&p, serde_json::to_string_pretty(a)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn rand_hex(n: usize) -> String {
    linkee_vault_core::crypto::random_bytes::<32>()[..n]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn b64url(b: &[u8]) -> String {
    B64URL.encode(b)
}

fn decode_jwt_sub(token: &str) -> Result<String> {
    let payload = token.split('.').nth(1).context("not a JWT")?;
    let raw = B64URL.decode(payload).context("bad JWT payload")?;
    let v: serde_json::Value = serde_json::from_slice(&raw)?;
    v["sub"]
        .as_str()
        .map(|s| s.to_string())
        .context("no sub claim")
}

/// 打开系统浏览器（失败时只打印 URL）。
fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        // 不能走 `cmd /c start <url>`：URL 里既有 `&` 又有 `%`，cmd 会把 `&` 当命令分隔符，
        // 浏览器实际只拿到 `…/authorize?response_type=code`，auth-service 于是报
        // “请求参数非法: client_id/redirect_uri 必填”。ShellExecuteW 不经过任何 shell 解析。
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        let wide = |s: &str| -> Vec<u16> {
            OsStr::new(s)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        };
        let verb = wide("open");
        let target = wide(url);
        let rc = unsafe {
            windows_sys::Win32::UI::Shell::ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            )
        } as isize;
        // ShellExecuteW 返回值 <= 32 表示失败（HRESULT 风格的错误码）。
        if rc > 32 {
            return;
        }
        eprintln!("请在浏览器打开：{url}");
        return;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let cmd = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        if std::process::Command::new(cmd).arg(url).spawn().is_ok() {
            return;
        }
        eprintln!("请在浏览器打开：{url}");
    }
}

fn dcr_register(issuer: &str, redirect_uri: &str) -> Result<String> {
    let url = format!("{issuer}/oauth2/register");
    let body = serde_json::json!({
        "client_name": "Linkee Vault CLI",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid"
    });
    let resp = ureq::post(&url).send_json(body).map_err(|e| match e {
        ureq::Error::Status(code, r) => anyhow::anyhow!(
            "DCR 失败（HTTP {code}）：{}",
            r.into_string().unwrap_or_default()
        ),
        other => anyhow::anyhow!("DCR 请求失败：{other}"),
    })?;
    let v: serde_json::Value = resp.into_json()?;
    v["client_id"]
        .as_str()
        .map(|s| s.to_string())
        .context("DCR 未返回 client_id")
}

/// 执行登录：返回 Auth（含 account_id/access_token）。
pub fn login(issuer: &str) -> Result<Auth> {
    let listener = TcpListener::bind("127.0.0.1:0").context("绑定 loopback 失败")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    // 每次登录重新注册 DCR 客户端：loopback 端口是随机的，旧 client_id 绑定的
    // redirect_uri 端口会不一致（报“redirect_uri 与登记值不一致”）。DCR 客户端数量
    // 由 auth-service 限额清理；此处不做旧 client 复用。
    let client_id =
        dcr_register(issuer, &redirect_uri).context("动态注册客户端失败（auth-service DCR）")?;

    let verifier = rand_hex(32);
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    let state = rand_hex(16);
    let auth_url = build_authorize_url(issuer, &client_id, &redirect_uri, &state, &challenge);
    println!("请在浏览器完成微信扫码登录（等待回调 {redirect_uri}）");
    open_browser(&auth_url);
    eprintln!("如未自动打开，请访问：{auth_url}");

    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(180);
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(x) => break x,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    bail!("等待登录回调超时");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(e.into()),
        }
    };
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf)?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let first = req.lines().next().unwrap_or("");
    let path = first.split_whitespace().nth(1).unwrap_or("");
    let query = path.split('?').nth(1).unwrap_or("");
    let params: std::collections::HashMap<&str, &str> = query
        .split('&')
        .filter_map(|kv| {
            let mut it = kv.splitn(2, '=');
            Some((it.next()?, it.next()?))
        })
        .collect();
    let body = "<html><body style='font-family:system-ui;padding:40px'><h2>登录完成，请回到终端。</h2></body></html>";
    let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes());
    let _ = stream.flush();
    if params.get("state").copied() != Some(state.as_str()) {
        bail!("登录 state 校验失败");
    }
    let code = params.get("code").copied().context("回调缺少 code")?;

    let token_url = format!("{issuer}/oauth2/token");
    let resp = ureq::post(&token_url)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .send_string(&format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}&resource={}",
            urlencode(code),
            urlencode(&redirect_uri),
            urlencode(&client_id),
            verifier,
            urlencode(VAULT_RESOURCE)
        ))
        .map_err(|e| match e {
            ureq::Error::Status(code, r) => anyhow::anyhow!(
                "换 token 失败（HTTP {code}）：{}",
                r.into_string().unwrap_or_default()
            ),
            other => anyhow::anyhow!("换 token 请求失败：{other}"),
        })?;
    let v: serde_json::Value = resp.into_json()?;
    let access_token = v["access_token"]
        .as_str()
        .context("token 响应缺少 access_token")?
        .to_string();
    let refresh_token = v["refresh_token"].as_str().unwrap_or("").to_string();
    let expires_in = v["expires_in"].as_u64().unwrap_or(1800);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let account_id = decode_jwt_sub(&access_token).context("无法从 access token 读取 sub")?;
    let auth = Auth {
        issuer: issuer.to_string(),
        access_token,
        refresh_token,
        expires_at: now + expires_in,
        account_id,
        client_id,
    };
    save(&auth)?;
    Ok(auth)
}

/// 组装授权请求 URL。服务端对缺 `client_id`/`redirect_uri` 的请求直接回
/// invalid_request，因此所有必填参数必须在这一处一次拼全，不要分散在调用方。
fn build_authorize_url(
    issuer: &str,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
) -> String {
    format!(
        "{issuer}/oauth2/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid&resource={}&state={}&code_challenge={}&code_challenge_method=S256",
        urlencode(client_id),
        urlencode(redirect_uri),
        urlencode(VAULT_RESOURCE),
        state,
        challenge
    )
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 访问令牌过期前自动刷新（refresh_token）；失败返回 None（调用方按 401 处理）。
pub fn refresh_if_needed() -> Option<Auth> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let a = load().ok()??;
    if a.expires_at > now + 60 {
        return Some(a);
    }
    if a.refresh_token.is_empty() {
        return None;
    }
    let url = format!("{}/oauth2/token", a.issuer);
    let resp = ureq::post(&url)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .send_string(&format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            urlencode(&a.refresh_token),
            urlencode(&a.client_id)
        ))
        .ok()?;
    let v: serde_json::Value = resp.into_json().ok()?;
    let access = v["access_token"].as_str()?.to_string();
    let expires_in = v["expires_in"].as_u64().unwrap_or(900);
    let refresh = v["refresh_token"]
        .as_str()
        .unwrap_or(&a.refresh_token)
        .to_string();
    let mut next = a;
    next.access_token = access;
    next.refresh_token = refresh;
    next.expires_at = now + expires_in;
    let _ = save(&next);
    Some(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_params(url: &str) -> std::collections::HashMap<String, String> {
        let q = url.split('?').nth(1).expect("URL 缺少查询串");
        q.split('&')
            .filter_map(|kv| {
                let mut it = kv.splitn(2, '=');
                Some((it.next()?.to_string(), it.next().unwrap_or("").to_string()))
            })
            .collect()
    }

    // 回归：授权 URL 必须带齐服务端要求的参数。缺 client_id/redirect_uri 时
    // auth-service 直接回 invalid_request（浏览器只拿到半截 URL 就会这样）。
    #[test]
    fn authorize_url_keeps_every_required_parameter() {
        let url = build_authorize_url(
            "https://linkee.top/auth",
            "client-abc",
            "http://127.0.0.1:5555/callback",
            "state123",
            "challenge456",
        );
        let p = query_params(&url);
        assert!(url.starts_with("https://linkee.top/auth/oauth2/authorize?"));
        assert_eq!(p.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(p.get("client_id").map(String::as_str), Some("client-abc"));
        assert_eq!(
            p.get("redirect_uri").map(String::as_str),
            Some("http%3A%2F%2F127.0.0.1%3A5555%2Fcallback")
        );
        assert_eq!(p.get("scope").map(String::as_str), Some("openid"));
        assert_eq!(
            p.get("resource").map(String::as_str),
            Some("https%3A%2F%2Flinkee.top%2Fvault")
        );
        assert_eq!(p.get("state").map(String::as_str), Some("state123"));
        assert_eq!(
            p.get("code_challenge").map(String::as_str),
            Some("challenge456")
        );
        assert_eq!(
            p.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
    }
}
