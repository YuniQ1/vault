//! 系统剪贴板写入（M1：仅人工终端路径使用）。
//!
//! 密码只经 stdin 传给剪贴板工具，不进入命令行参数，避免 `ps`/shell 历史泄漏。

use anyhow::{Context, Result, bail};
use std::io::Write;
use std::process::{Command, Stdio};

/// 把 secret 写入系统剪贴板，返回实际使用的工具名（用于审计上下文）。
pub fn copy(secret: &str) -> Result<&'static str> {
    #[cfg(target_os = "macos")]
    {
        pipe("pbcopy", &[], secret).context("写入 macOS 剪贴板失败")?;
        return Ok("pbcopy");
    }
    #[cfg(target_os = "linux")]
    {
        for (program, args) in [
            ("wl-copy", &[][..]),
            ("xclip", &["-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--input"][..]),
        ] {
            match pipe(program, args, secret) {
                Ok(()) => return Ok(program),
                Err(e) if is_not_found(&e) => continue,
                Err(e) => {
                    return Err(e).with_context(|| format!("写入 Linux 剪贴板失败（{program}）"));
                }
            }
        }
        bail!("找不到剪贴板工具：请安装 wl-clipboard（wl-copy）或 xclip/xsel");
    }
    #[cfg(target_os = "windows")]
    {
        pipe("clip", &[], secret).context("写入 Windows 剪贴板失败")?;
        return Ok("clip");
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = secret;
        bail!("当前平台暂不支持剪贴板复制");
    }
}

fn pipe(program: &str, args: &[&str], secret: &str) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let mut stdin = child
            .stdin
            .take()
            .with_context(|| format!("{program} stdin 不可用"))?;
        stdin.write_all(secret.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("{program} 退出失败：{}", err.trim());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_not_found(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .map(|io| io.kind() == std::io::ErrorKind::NotFound)
        .unwrap_or(false)
}
