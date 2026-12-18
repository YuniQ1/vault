//! 系统钥匙串：macOS Keychain / Linux Secret Service（`secret-tool`）/ Windows Credential Manager（DPAPI 保护）。
//! 主密码只经系统 API/子进程短暂传递，不打印值。

pub const SERVICE: &str = "linkee-vault-master";

fn account() -> String {
    std::env::var("USER").unwrap_or_else(|_| "linkee".into())
}

/// 读取主密码（不存在返回 None）。
pub fn get_master_password() -> Option<Vec<u8>> {
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("secret-tool")
            .args(["lookup", "service", SERVICE, "account", &account()])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let mut v = out.stdout;
        while v.last() == Some(&b'\n') || v.last() == Some(&b'\r') {
            v.pop();
        }
        if v.is_empty() { None } else { Some(v) }
    }
    #[cfg(target_os = "windows")]
    {
        return win::get();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("security")
            .args([
                "find-generic-password",
                "-a",
                &account(),
                "-s",
                SERVICE,
                "-w",
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let mut v = out.stdout;
        while v.last() == Some(&b'\n') || v.last() == Some(&b'\r') {
            v.pop();
        }
        if v.is_empty() { None } else { Some(v) }
    }
}

/// 写入/更新主密码到 Keychain（值只经 argv 短暂传递，不写日志）。
pub fn set_master_password(pw: &[u8]) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Write;
        let mut child = std::process::Command::new("secret-tool")
            .args([
                "store",
                "--label=Linkee Vault master password",
                "service",
                SERVICE,
                "account",
                &account(),
            ])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| anyhow::anyhow!("未安装 secret-tool/libsecret：{e}"))?;
        child.stdin.as_mut().unwrap().write_all(pw)?;
        let st = child.wait()?;
        if !st.success() {
            anyhow::bail!("secret-tool 写入失败（{:?}）", st.code());
        }
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        return win::set(pw);
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        anyhow::bail!("当前平台暂不支持系统钥匙串");
    }
    #[cfg(target_os = "macos")]
    {
        let s = std::str::from_utf8(pw).map_err(|_| anyhow::anyhow!("密码必须是 UTF-8"))?;
        let status = std::process::Command::new("security")
            .args([
                "add-generic-password",
                "-U",
                "-a",
                &account(),
                "-s",
                SERVICE,
                "-w",
                s,
            ])
            .status()?;
        if !status.success() {
            anyhow::bail!("写入 Keychain 失败（security 退出码 {:?}）", status.code());
        }
        Ok(())
    }
}

/// 删除 Keychain 条目（不存在也成功）。
pub fn delete_master_password() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("secret-tool")
            .args(["clear", "service", SERVICE, "account", &account()])
            .output();
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        win::delete();
        return Ok(());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("security")
            .args(["delete-generic-password", "-a", &account(), "-s", SERVICE])
            .output();
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::c_void;
    use std::ptr;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };

    const TARGET: &str = "linkee-vault-master";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn get() -> Option<Vec<u8>> {
        unsafe {
            let target = wide(TARGET);
            let mut p: *mut CREDENTIALW = ptr::null_mut();
            if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) == 0 || p.is_null() {
                return None;
            }
            let c = &*p;
            let v = std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize)
                .to_vec();
            CredFree(p as *const c_void);
            if v.is_empty() { None } else { Some(v) }
        }
    }

    pub fn set(pw: &[u8]) -> anyhow::Result<()> {
        unsafe {
            let mut target = wide(TARGET);
            let mut user = wide(&super::account());
            let cred = CREDENTIALW {
                Flags: 0,
                Type: CRED_TYPE_GENERIC,
                TargetName: target.as_mut_ptr(),
                Comment: ptr::null_mut(),
                LastWritten: FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                },
                CredentialBlobSize: pw.len() as u32,
                CredentialBlob: pw.as_ptr() as *mut u8,
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                AttributeCount: 0,
                Attributes: ptr::null_mut(),
                TargetAlias: ptr::null_mut(),
                UserName: user.as_mut_ptr(),
            };
            if CredWriteW(&cred, 0) == 0 {
                anyhow::bail!("Windows Credential Manager 写入失败");
            }
            Ok(())
        }
    }

    pub fn delete() {
        unsafe {
            let target = wide(TARGET);
            let _ = CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0);
        }
    }
}
